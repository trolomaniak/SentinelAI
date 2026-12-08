using System.Globalization;
using System.Security;
using SentinelAI.Contracts.Fleet;
using SentinelAI.Updates;

namespace SentinelAI.Core.Fleet;

internal sealed class FleetAgentRelease(AgentUpdatePackage package)
{
    private const string AgentArtifactId = "sentinelai-agent-win-x64";

    public async Task<FleetAgentOffer> ReadAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            // ReadManifestAsync preserves the exact document limit of the package the Agent can fetch.
            // Inspect the two paths so its null result can distinguish absence from an invalid envelope.
            var manifestPresent = IsFilePresent(Path.Combine(package.Directory, AgentUpdatePackage.ManifestFileName));
            var packagePresent = IsFilePresent(Path.Combine(package.Directory, AgentUpdatePackage.PackageFileName));
            if (!manifestPresent || !packagePresent)
            {
                return new("notOffered", null);
            }

            var bytes = await package.ReadManifestAsync(cancellationToken);
            return bytes is not null &&
                UpdateManifestFormat.ReadUnauthenticated(bytes) is { ArtifactId: AgentArtifactId } manifest
                ? new("offered", manifest.Version)
                : new("unavailable", null);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SecurityException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return new("unavailable", null);
        }
    }

    public static string Classify(FleetAgentOffer offer, string? observedVersion, bool currentInventory)
    {
        if (offer.State == "notOffered")
        {
            return "notOffered";
        }

        if (offer.State != "offered" || !currentInventory ||
            !UpdateManifestFormat.TryParseVersion(offer.Version, out var offered) ||
            !TryObservedRelease(observedVersion, out var observed))
        {
            return "unknown";
        }

        var comparison = observed.CompareTo(offered);
        return comparison switch { < 0 => "behind", > 0 => "ahead", _ => "current" };
    }

    private static bool TryObservedRelease(string? text, out Version release)
    {
        if (UpdateManifestFormat.TryParseVersion(text, out release))
        {
            return true;
        }

        // Inventory has historically carried the four-component assembly version. The updater
        // compares major, minor and build, so the assembly revision does not change the result.
        if (text is not { Length: >= 7 and <= 23 })
        {
            return false;
        }

        var separator = text.LastIndexOf('.');
        if (separator < 5)
        {
            return false;
        }

        var revision = text.AsSpan(separator + 1);
        return revision.Length is >= 1 and <= 5 && (revision.Length == 1 || revision[0] != '0') &&
            revision.IndexOfAnyExceptInRange('0', '9') < 0 &&
            ushort.TryParse(revision, NumberStyles.None, CultureInfo.InvariantCulture, out _) &&
            UpdateManifestFormat.TryParseVersion(text[..separator], out release);
    }

    private static bool IsFilePresent(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.Directory) != 0)
            {
                throw new IOException("An Agent update component is not a file.");
            }

            return true;
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
    }
}
