using System;
using System.ComponentModel;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

internal static class Ipv6Inventory
{
    const ushort AfInet6 = 23;

    // SOCKADDR_INET is a union. Its IPv6 member determines size and alignment.
    [StructLayout(LayoutKind.Explicit, Size = 28)]
    struct SockaddrInet {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(4)] private uint alignment;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct AddressPrefix {
        public SockaddrInet Address;
        public byte Length;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct Route {
        public ulong InterfaceLuid;
        public uint InterfaceIndex;
        public AddressPrefix Destination;
        public SockaddrInet NextHop;
        public byte SitePrefixLength;
        public uint ValidLifetime, PreferredLifetime, Metric, Protocol;
        public byte Loopback, AutoconfigureAddress, Publish, Immortal;
        public uint Age, Origin;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct RouteTable {
        public uint Count;
        public Route First;
    }

    [DllImport("iphlpapi.dll")]
    static extern int GetIpForwardTable2(ushort family, out IntPtr table);
    [DllImport("iphlpapi.dll")]
    static extern void FreeMibTable(IntPtr table);

    internal static bool Present()
    {
        if (NetworkInterface.GetAllNetworkInterfaces().SelectMany(adapter => adapter.GetIPProperties().UnicastAddresses).Any(address =>
            address.Address.AddressFamily == AddressFamily.InterNetworkV6 &&
            (address.Address.GetAddressBytes()[0] & 0xe0) == 0x20 &&
            (address.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred ||
             address.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Deprecated))) return true;

        IntPtr table;
        int code = GetIpForwardTable2(AfInet6, out table);
        if (code == 1168 || code == 50) return false; // No IPv6 routes, or the stack is disabled.
        if (code != 0) throw new Win32Exception(code);
        try {
            int offset = Marshal.OffsetOf(typeof(RouteTable), "First").ToInt32();
            int size = Marshal.SizeOf(typeof(Route));
            int count = Marshal.ReadInt32(table);
            for (int i = 0; i < count; i++) {
                Route route = (Route)Marshal.PtrToStructure(IntPtr.Add(table, offset + i * size), typeof(Route));
                if (route.Destination.Address.Family == AfInet6 && route.Destination.Length == 0 && route.ValidLifetime != 0)
                    return true;
            }
            return false;
        } finally { FreeMibTable(table); }
    }
}
