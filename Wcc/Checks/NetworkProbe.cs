using System.Net;
using System.Net.Sockets;

namespace Wcc.Checks;

/// <summary>
/// Finds out which IP versions can reach the internet, so that a version the local network
/// does not provide is not reported as a failure of every checked target.
/// </summary>
internal static class NetworkProbe
{
    // Any public address works, because connecting a UDP socket only selects a route and a source
    // address. No packet is sent.
    private static readonly IPAddress PublicIPv4 = IPAddress.Parse("8.8.8.8");
    private static readonly IPAddress PublicIPv6 = IPAddress.Parse("2001:4860:4860::8888");

    internal static bool HasBothProtocols() => HasUsableRoute(PublicIPv4) && HasUsableRoute(PublicIPv6);

    internal static bool HasUsableRoute(IPAddress destination)
    {
        try
        {
            using var socket = new Socket(destination.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            socket.Connect(destination, 53);
            return socket.LocalEndPoint is IPEndPoint source && IsUsableSource(source.Address);
        }
        catch (SocketException)
        {
            // The IP version is disabled or has no route to the destination.
            return false;
        }
    }

    /// <summary>
    /// VPNs and container networks often assign unique local IPv6 addresses (fc00::/7) that have a
    /// route but no way out, so only a global IPv6 source address counts. Private IPv4 addresses
    /// are fine because they normally pass through address translation.
    /// </summary>
    internal static bool IsUsableSource(IPAddress address)
    {
        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any))
        {
            return false;
        }

        return address.AddressFamily == AddressFamily.InterNetworkV6
            ? address is { IsIPv6LinkLocal: false, IsIPv6SiteLocal: false, IsIPv6UniqueLocal: false }
            : address.GetAddressBytes() is not [169, 254, ..];
    }
}
