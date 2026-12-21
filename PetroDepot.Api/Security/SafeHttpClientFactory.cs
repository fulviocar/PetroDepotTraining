namespace PetroDepot.Api.Security
{
    using System.Net;
    using System.Net.Sockets;

    public static class SafeHttpClientFactory
    {
        public static HttpClient Create(
            HashSet<string> allowedHosts)
        {
            var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false,
                ConnectTimeout = TimeSpan.FromSeconds(5)
            };

            handler.ConnectCallback = async (context, cancellationToken) =>
            {
                var host = context.DnsEndPoint.Host.TrimEnd('.');
                var port = context.DnsEndPoint.Port;

                if (!allowedHosts.Contains(host) || port != 443)
                    throw new HttpRequestException("Destination not allowed.");

                var addresses = await Dns.GetHostAddressesAsync(
                    host, cancellationToken);

                if (addresses.Length == 0 ||
                    addresses.Any(address => !IsPublicAddress(address)))
                {
                    throw new HttpRequestException(
                        "Destination resolves to a prohibited address.");
                }

                Exception? lastError = null;

                foreach (var address in addresses)
                {
                    var socket = new Socket(
                        address.AddressFamily,
                        SocketType.Stream,
                        ProtocolType.Tcp);

                    try
                    {
                        await socket.ConnectAsync(
                            new IPEndPoint(address, port),
                            cancellationToken);

                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch (Exception ex)
                    {
                        lastError = ex;
                        socket.Dispose();
                    }
                }

                throw new HttpRequestException(
                    "Unable to connect to the approved destination.",
                    lastError);
            };

            return new HttpClient(handler)
            {
                Timeout = TimeSpan.FromSeconds(10)
            };
        }

        private static bool IsPublicAddress(IPAddress address)
        {
            if (address.IsIPv4MappedToIPv6)
                address = address.MapToIPv4();

            if (IPAddress.IsLoopback(address))
                return false;

            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                var b = address.GetAddressBytes();

                return !(b[0] == 0 ||
                         b[0] == 10 ||
                         b[0] == 127 ||
                         (b[0] == 100 && b[1] >= 64 && b[1] <= 127) ||
                         (b[0] == 169 && b[1] == 254) ||
                         (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                         (b[0] == 192 && b[1] == 168) ||
                         (b[0] == 192 && b[1] == 0) ||
                         (b[0] == 198 && (b[1] == 18 || b[1] == 19)) ||
                         b[0] >= 224);
            }

            if (address.AddressFamily == AddressFamily.InterNetworkV6)
            {
                var b = address.GetAddressBytes();

                // Permit only global-unicast IPv6 addresses (2000::/3).
                return (b[0] & 0xE0) == 0x20 &&
                       !(b[0] == 0x20 &&
                         b[1] == 0x01 &&
                         b[2] == 0x0D &&
                         b[3] == 0xB8); // Documentation range
            }

            return false;
        }
    }
}
