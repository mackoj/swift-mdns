public import MDNS
import NIOCore
import NIOPosix

/// Advertises and finds services on the local network, with its own sockets on port 5353 shared with the system's
/// responder.
///
/// It does not probe for name conflicts (RFC 6762, section 8.1): use instance and host names that are unique, such as
/// random ones.
///
/// On iOS, tvOS and visionOS an app needs the `com.apple.developer.networking.multicast` entitlement.
public actor MulticastDNS {
    public enum Failure: Error, Hashable, Sendable {
        /// No interface supports multicast.
        case noInterface
        /// ``MulticastDNS/shutdown()`` was called.
        case shutDown
    }

    /// A service with addresses ready to connect to.
    public struct ResolvedService: Hashable, Sendable {
        public var service: DiscoveredService
        /// Link-local addresses carry the interface they were heard on, as in `fe80::1%en0`.
        public var addresses: [String]
    }

    private struct Watcher {
        var type: String
        var subtype: String?
        /// Set to follow one instance only.
        var instance: String?
        var seen: Set<ResolvedService> = []
        var continuation: AsyncStream<ResolvedService>.Continuation
    }

    private let sockets: [MulticastSocket]
    private let packets: AsyncStream<Packet>.Continuation
    private var receiving: Task<Void, Never>?
    private var services: [Service] = []
    /// One cache per interface, since a link-local address belongs to one.
    private var caches: [String: ServiceCache] = [:]
    private var watchers: [Int: Watcher] = [:]
    private var queries: [Int: Task<Void, Never>] = [:]
    private var nextWatcher = 0
    private var isShutDown = false
    private let start = ContinuousClock.now

    /// Opens the sockets.
    ///
    /// - Parameter interfaces: the interfaces to use, such as `en0`. By default every one that carries a local
    ///   network, which leaves out loopback and tunnels.
    public init(interfaces: Set<String>? = nil) async throws {
        let (stream, continuation) = AsyncStream.makeStream(of: Packet.self, bufferingPolicy: .bufferingNewest(512))
        sockets = try await MulticastSocket.bindAll(
            on: MultiThreadedEventLoopGroup.singleton, interfaces: interfaces, packets: continuation)
        packets = continuation
        receiving = Task { [weak self] in
            for await packet in stream { await self?.receive(packet) }
        }
    }

    /// Withdraws the services and closes the sockets. Every browse ends.
    public func shutdown() async {
        guard !isShutDown else { return }
        isShutDown = true
        if !services.isEmpty { sendToAll(Responder.goodbye(to: services)) }
        for watcher in watchers.values { watcher.continuation.finish() }
        for query in queries.values { query.cancel() }
        packets.finish()
        for socket in sockets { try? await socket.channel.close().get() }
    }

    /// Replaces what this host advertises, and says goodbye to what it no longer does.
    public func advertise(_ services: [Service]) {
        guard !isShutDown else { return }
        let gone = self.services.filter { old in
            !services.contains { $0.instance == old.instance && $0.type == old.type }
        }
        if !gone.isEmpty { sendToAll(Responder.goodbye(to: gone)) }
        self.services = services
        guard !services.isEmpty else { return }
        announce()
        // Announced twice, one second apart (RFC 6762, section 8.3).
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(1))
            await self?.announce()
        }
    }

    /// Follows the instances of `type`, such as `_http._tcp`: one element when a service is first known and one each
    /// time it changes, until the stream is dropped.
    public func browse(_ type: String, subtype: String? = nil) -> AsyncStream<ResolvedService> {
        watch(type: type, subtype: subtype, instance: nil)
    }

    /// Follows one instance whose name is already known.
    public func resolve(instance: String, type: String) -> AsyncStream<ResolvedService> {
        watch(type: type, subtype: nil, instance: instance)
    }

    // MARK: Internals

    private var now: Double {
        let (seconds, attoseconds) = (ContinuousClock.now - start).components
        return Double(seconds) + Double(attoseconds) / 1e18
    }

    private func sendToAll(_ message: DNSMessage) {
        for socket in sockets { socket.send(message) }
    }

    private func announce() {
        guard !isShutDown, !services.isEmpty else { return }
        for socket in sockets { socket.send(Responder.announcement(of: services, addresses: socket.addresses)) }
    }

    private func watch(type: String, subtype: String?, instance: String?) -> AsyncStream<ResolvedService> {
        let (stream, continuation) = AsyncStream.makeStream(of: ResolvedService.self)
        guard !isShutDown else {
            continuation.finish()
            return stream
        }
        let id = nextWatcher
        nextWatcher += 1
        watchers[id] = Watcher(type: type, subtype: subtype, instance: instance, continuation: continuation)
        continuation.onTermination = { [weak self] _ in
            Task { await self?.stopWatching(id) }
        }
        update(id)
        // Asks at once, then after 1 s, 2 s, 4 s, … up to a minute (RFC 6762, section 5.2).
        queries[id] = Task { [weak self] in
            var delay = Duration.seconds(1)
            while !Task.isCancelled {
                await self?.query(id)
                do { try await Task.sleep(for: delay) } catch { return }
                delay = min(delay * 2, .seconds(60))
            }
        }
        return stream
    }

    private func stopWatching(_ id: Int) {
        watchers[id] = nil
        queries.removeValue(forKey: id)?.cancel()
    }

    private func query(_ id: Int) {
        guard let watcher = watchers[id], !isShutDown else { return }
        for socket in sockets {
            let cache = caches[socket.interface] ?? ServiceCache()
            var questions: [DNSQuestion] = []
            if let instance = watcher.instance {
                let name = instance + ServiceCache.browseName(type: watcher.type, subtype: nil)
                questions = [DNSQuestion(name: name, type: .srv), DNSQuestion(name: name, type: .txt)]
                questions += cache.questions(instance: instance, type: watcher.type, at: now)
                    .filter { !questions.contains($0) }
            } else {
                let name = ServiceCache.browseName(type: watcher.type, subtype: watcher.subtype)
                questions = [DNSQuestion(name: name, type: .ptr)]
                for instance in cache.instances(of: watcher.type, subtype: watcher.subtype, at: now).prefix(20) {
                    questions += cache.questions(instance: instance, type: watcher.type, at: now)
                }
            }
            socket.send(DNSMessage(questions: questions))
        }
    }

    private func receive(_ packet: Packet) {
        guard !isShutDown, let message = try? DNSMessage(parsing: packet.bytes) else { return }
        let socket = sockets[packet.socket]
        if message.isResponse {
            // A forged reply from another port is ignored (RFC 6762, section 6).
            guard packet.remote.port == MulticastSocket.port else { return }
            caches[socket.interface, default: ServiceCache()].insert(message, at: now)
            for id in watchers.keys { complete(id, on: socket) }
        } else {
            let isLegacy = packet.remote.port != MulticastSocket.port
            guard
                let reply = Responder.reply(
                    to: message, services: services, addresses: socket.addresses, isLegacy: isLegacy)
            else { return }
            let isUnicast = isLegacy || message.questions.allSatisfy(\.prefersUnicast)
            socket.send(reply, to: isUnicast ? packet.remote : nil)
        }
    }

    /// Reports what the watcher waits for, and asks for what is missing.
    private func complete(_ id: Int, on socket: MulticastSocket) {
        update(id)
        guard let watcher = watchers[id], let cache = caches[socket.interface] else { return }
        let instances =
            watcher.instance.map { [$0] }
            ?? cache.instances(of: watcher.type, subtype: watcher.subtype, at: now)
        // Only once a first record is known: the periodic query covers the rest.
        let questions = instances.prefix(20).flatMap { cache.questions(instance: $0, type: watcher.type, at: now) }
            .filter { $0.type == .a || $0.type == .aaaa }
        if !questions.isEmpty { socket.send(DNSMessage(questions: questions)) }
    }

    private func update(_ id: Int) {
        guard var watcher = watchers[id] else { return }
        for (interface, cache) in caches {
            let instances =
                watcher.instance.map { [$0] }
                ?? cache.instances(of: watcher.type, subtype: watcher.subtype, at: now)
            for instance in instances {
                guard let service = cache.service(instance: instance, type: watcher.type, at: now) else { continue }
                let resolved = ResolvedService(
                    service: service, addresses: service.addresses.map { $0.text(interface: interface) })
                if watcher.seen.insert(resolved).inserted { watcher.continuation.yield(resolved) }
            }
        }
        watchers[id] = watcher
    }
}
