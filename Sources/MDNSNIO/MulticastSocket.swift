import MDNS
import NIOCore
import NIOPosix

/// A datagram and where it came from.
struct Packet: Sendable {
    var socket: Int
    var remote: SocketAddress
    var bytes: [UInt8]
}

/// One socket on port 5353 for one interface and one IP version, so that a query heard there is answered there, with
/// the addresses valid on that link.
struct MulticastSocket: Sendable {
    let channel: any Channel
    let group: SocketAddress
    /// The interface's name, the scope of its link-local addresses.
    let interface: String
    /// This host's addresses on the interface.
    let addresses: [IPAddress]

    static let port = 5353

    /// Binds a socket per usable interface and IP version. An interface that refuses is left out; it throws the last
    /// error when none works.
    static func bindAll(
        on group: any EventLoopGroup, interfaces allowed: Set<String>?, packets: AsyncStream<Packet>.Continuation
    ) async throws -> [MulticastSocket] {
        let devices = try System.enumerateDevices().filter { device in
            guard device.multicastSupported, device.address != nil else { return false }
            if let allowed { return allowed.contains(device.name) }
            // Tunnels and Apple's peer-to-peer links carry no local network.
            return !["lo", "utun", "awdl", "llw", "anpi", "ap", "gif", "stf"].contains { device.name.hasPrefix($0) }
        }
        var sockets: [MulticastSocket] = []
        var failure: (any Error)?
        for (_, sameInterface) in Dictionary(grouping: devices, by: \.name).sorted(by: { $0.key < $1.key }) {
            let addresses = sameInterface.compactMap { $0.address.flatMap(IPAddress.init) }
            for isIPv6 in [false, true] {
                guard let device = sameInterface.first(where: { ($0.address?.protocol == .inet6) == isIPv6 }) else {
                    continue
                }
                do {
                    let index = sockets.count
                    let destination = try SocketAddress(ipAddress: isIPv6 ? "ff02::fb" : "224.0.0.251", port: port)
                    let channel = try await bind(
                        isIPv6: isIPv6, device: device, group: destination, on: group, index: index, packets: packets)
                    sockets.append(
                        MulticastSocket(
                            channel: channel, group: destination, interface: device.name, addresses: addresses))
                } catch {
                    failure = error
                }
            }
        }
        if sockets.isEmpty { throw failure ?? MulticastDNS.Failure.noInterface }
        return sockets
    }

    private static func bind(
        isIPv6: Bool, device: NIONetworkDevice, group: SocketAddress, on eventLoops: any EventLoopGroup, index: Int,
        packets: AsyncStream<Packet>.Continuation
    ) async throws -> any Channel {
        var bootstrap = DatagramBootstrap(group: eventLoops)
            // Other mDNS software on the host shares the port (RFC 6762, section 15.1).
            .channelOption(.socketOption(.so_reuseaddr), value: 1)
            .channelOption(.socketOption(.so_reuseport), value: 1)
            .channelInitializer { channel in
                channel.eventLoop.makeCompletedFuture {
                    try channel.pipeline.syncOperations.addHandler(PacketHandler(index: index, packets: packets))
                }
            }
        if isIPv6 {
            bootstrap = bootstrap.channelOption(
                ChannelOptions.Types.SocketOption(level: .ipv6, name: .ipv6_v6only), value: 1)
        }
        let channel = try await bootstrap.bind(host: isIPv6 ? "::" : "0.0.0.0", port: port).get()
        do {
            guard let multicast = channel as? any MulticastChannel, let options = channel as? any SocketOptionProvider
            else { throw MulticastDNS.Failure.noInterface }
            try await multicast.joinGroup(group, device: device).get()
            // Other programs on this host must hear us too, and a hop limit of 255 shows that a packet is from this link
            // (RFC 6762, section 11).
            if isIPv6 {
                try await options.setIPv6MulticastIF(CUnsignedInt(device.interfaceIndex)).get()
                try await options.setIPv6MulticastHops(255).get()
                try await channel.setOption(
                    ChannelOptions.Types.SocketOption(level: .ipv6, name: .ipv6_multicast_loop), value: 1
                ).get()
            } else if case .v4(let address)? = device.address {
                try await options.setIPMulticastIF(address.address.sin_addr).get()
                try await options.setIPMulticastLoop(1).get()
                try await options.setIPMulticastTTL(255).get()
            }
            #if os(Linux)
            // Linux gives a socket every group joined by any socket of the host unless told not to:
            // IP_MULTICAST_ALL is 49 and IPV6_MULTICAST_ALL is 29 in <linux/in.h> and <linux/in6.h>.
            if isIPv6 {
                try? await channel.setOption(
                    ChannelOptions.Types.SocketOption(level: .ipv6, name: .init(rawValue: 29)), value: 0
                ).get()
            } else {
                try? await channel.setOption(
                    ChannelOptions.Types.SocketOption(level: .ip, name: .init(rawValue: 49)), value: 0
                ).get()
            }
            #endif
            return channel
        } catch {
            try? await channel.close().get()
            throw error
        }
    }

    func send(_ message: DNSMessage, to destination: SocketAddress? = nil) {
        let envelope = AddressedEnvelope(
            remoteAddress: destination ?? group, data: channel.allocator.buffer(bytes: message.encoded()))
        // Datagrams are best effort: a lost one is asked for or announced again.
        channel.writeAndFlush(envelope, promise: nil)
    }
}

private final class PacketHandler: ChannelInboundHandler {
    typealias InboundIn = AddressedEnvelope<ByteBuffer>

    private let index: Int
    private let packets: AsyncStream<Packet>.Continuation

    init(index: Int, packets: AsyncStream<Packet>.Continuation) {
        self.index = index
        self.packets = packets
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let envelope = unwrapInboundIn(data)
        packets.yield(
            Packet(socket: index, remote: envelope.remoteAddress, bytes: Array(envelope.data.readableBytesView)))
    }

    /// An ICMP error reported on the socket concerns one datagram: the socket stays open.
    func errorCaught(context: ChannelHandlerContext, error: any Error) {}
}

extension IPAddress {
    init?(_ address: SocketAddress) {
        guard let text = address.ipAddress else { return nil }
        // The packed form drops the scope, which means nothing to other hosts.
        switch address {
        case .v4: self = .v4(text.split(separator: ".").compactMap { UInt8($0) })
        case .v6(let ipv6):
            var raw = ipv6.address.sin6_addr
            // `in6_addr` is 16 plain bytes, read while `raw` is alive.
            self = .v6(withUnsafeBytes(of: &raw) { unsafe Array($0) })
        case .unixDomainSocket: return nil
        }
    }

    /// The textual form, scoped to `interface` when it is link-local.
    func text(interface: String) -> String {
        switch self {
        case .v4(let bytes): return bytes.map(String.init).joined(separator: ".")
        case .v6(let bytes):
            let groups = stride(from: 0, to: 16, by: 2).map {
                String(UInt16(bytes[$0]) << 8 | UInt16(bytes[$0 + 1]), radix: 16)
            }
            return groups.joined(separator: ":") + (isLinkLocal ? "%\(interface)" : "")
        }
    }
}
