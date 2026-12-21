namespace PetroDepot.Api.Security
{
    using System.Net;
    using System.Net.Sockets;

    public static class SsrfProtection
    {
        public static async Task<bool> IsAllowedAsync(
            Uri uri,
            HashSet<string> allowedHosts)
        {
            if (!uri.IsAbsoluteUri)
                return false;

            if (uri.Scheme != Uri.UriSchemeHttps)
                return false;

            if (!uri.IsDefaultPort)
                return false;

            if (!string.IsNullOrEmpty(uri.UserInfo))
                return false;

            if (uri.HostNameType == UriHostNameType.IPv4 ||
                uri.HostNameType == UriHostNameType.IPv6)
                return false;

            var host = uri.IdnHost.TrimEnd('.');

            if (!allowedHosts.Contains(host))
                return false;

            IPAddress[] addresses;

            try
            {
                addresses = await Dns.GetHostAddressesAsync(host);
            }
            catch
            {
                return false;
            }

            if (addresses.Length == 0)
                return false;

            return addresses.All(IsPublicAddress);
        }

        private static bool IsPublicAddress(IPAddress address)
        {
            if (address.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (address.IsIPv4MappedToIPv6)
                    address = address.MapToIPv4();

                else if (address.IsIPv6LinkLocal ||
                         address.IsIPv6SiteLocal ||
                         address.IsIPv6Multicast ||
                         IPAddress.IsLoopback(address))
                    return false;
            }

            if (IPAddress.IsLoopback(address))
                return false;

            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                var bytes = address.GetAddressBytes();

                return !(bytes[0] == 10 ||
                         bytes[0] == 127 ||
                         bytes[0] == 0 ||
                         (bytes[0] == 169 && bytes[1] == 254) ||
                         (bytes[0] == 172 &&
                          bytes[1] >= 16 && bytes[1] <= 31) ||
                         (bytes[0] == 192 && bytes[1] == 168) ||
                         (bytes[0] == 100 &&
                          bytes[1] >= 64 && bytes[1] <= 127) ||
                         bytes[0] >= 224);
            }

            return address.AddressFamily == AddressFamily.InterNetworkV6;
        }
    }
}
