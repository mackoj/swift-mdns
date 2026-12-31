/// A service to advertise with DNS-SD (RFC 6763).
public struct Service: Hashable, Sendable {
    /// The instance name, a single label that may hold dots and spaces.
    public var instance: String
    /// Such as `_http._tcp`.
    public var type: String
    /// Such as `_printer`, each browsable as `_printer._sub._http._tcp.local`.
    public var subtypes: [String]
    /// The host's first label: `kitchen` for `kitchen.local`.
    public var host: String
    public var port: UInt16
    /// In the order they are sent.
    public var txt: [(key: String, value: String)] { text.map { ($0.key, $0.value) } }
    private var text: [Entry]

    private struct Entry: Hashable, Sendable {
        var key: String
        var value: String
    }

    public init(
        instance: String, type: String, subtypes: [String] = [], host: String, port: UInt16,
        txt: [(key: String, value: String)] = []
    ) {
        self.instance = instance
        self.type = type
        self.subtypes = subtypes
        self.host = host
        self.port = port
        text = txt.map { Entry(key: $0.key, value: $0.value) }
    }

    static let local = DNSName(labels: ["local"])

    var typeName: DNSName { DNSName(labels: DNSName(type).labels + Self.local.labels) }
    var instanceName: DNSName { instance + typeName }
    var hostName: DNSName { host + Self.local }

    /// The records other hosts keep, for 75 minutes when they name a service and 2 minutes when they locate a host
    /// (RFC 6762, section 10).
    func records(addresses: [IPAddress], ttlScale: UInt32 = 1) -> [DNSRecord] {
        let long = 4500 * ttlScale
        let short = 120 * ttlScale
        var records = [DNSRecord(name: typeName, data: .ptr(instanceName), ttl: long)]
        for subtype in subtypes {
            let name = DNSName(labels: [subtype, "_sub"] + typeName.labels)
            records.append(DNSRecord(name: name, data: .ptr(instanceName), ttl: long))
        }
        records.append(
            DNSRecord(
                name: instanceName, data: .srv(priority: 0, weight: 0, port: port, target: hostName), ttl: short,
                cacheFlush: true))
        records.append(
            DNSRecord(
                name: instanceName, data: .txt(text.map { Array("\($0.key)=\($0.value)".utf8) }), ttl: long,
                cacheFlush: true))
        return records + addresses.map { DNSRecord(name: hostName, data: $0.recordData, ttl: short, cacheFlush: true) }
    }
}

public enum IPAddress: Hashable, Sendable {
    /// 4 bytes.
    case v4([UInt8])
    /// 16 bytes.
    case v6([UInt8])

    var recordData: DNSRecord.Data {
        switch self {
        case .v4(let bytes): .a(bytes)
        case .v6(let bytes): .aaaa(bytes)
        }
    }

    /// `fe80::/10`: meaningless without the interface it was seen on.
    public var isLinkLocal: Bool {
        if case .v6(let bytes) = self { bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80 } else { false }
    }
}

/// What a responder says about the services it advertises.
public enum Responder {
    /// The records that announce `services`, to send unasked when they appear or change.
    public static func announcement(of services: [Service], addresses: [IPAddress]) -> DNSMessage {
        DNSMessage(isResponse: true, answers: unique(services.flatMap { $0.records(addresses: addresses) }))
    }

    /// Tells other hosts to forget `services`. The host's addresses stay, since other services may use them.
    public static func goodbye(to services: [Service]) -> DNSMessage {
        DNSMessage(isResponse: true, answers: unique(services.flatMap { $0.records(addresses: [], ttlScale: 0) }))
    }

    /// The reply to `query`, or `nil` when it asks for nothing advertised here.
    ///
    /// - Parameter isLegacy: the query came from another port than 5353, so from a plain DNS resolver: the reply
    ///   repeats its identifier and question (RFC 6762, section 6.7).
    public static func reply(
        to query: DNSMessage, services: [Service], addresses: [IPAddress], isLegacy: Bool = false
    ) -> DNSMessage? {
        guard !query.isResponse else { return nil }
        let known = services.flatMap { $0.records(addresses: addresses) }
        var answers: [DNSRecord] = []
        for question in query.questions {
            for record in known
            where record.name == question.name && (question.type == .any || question.type == record.type) {
                // Known-answer suppression (section 7.1).
                let isKnown = query.answers.contains {
                    $0.name == record.name && $0.data == record.data && $0.ttl >= record.ttl / 2
                }
                if !isKnown { answers.append(record) }
            }
            // `_services._dns-sd._udp` lists the types (RFC 6763, section 9).
            if question.name == DNSName("_services._dns-sd._udp.local"), question.type == .ptr || question.type == .any
            {
                answers += services.map { DNSRecord(name: question.name, data: .ptr($0.typeName), ttl: 4500) }
            }
        }
        answers = unique(answers)
        guard !answers.isEmpty else { return nil }

        // What the asker will need next (RFC 6763, section 12).
        var additionals: [DNSRecord] = []
        for answer in answers {
            let related: [DNSRecord]
            switch answer.data {
            case .ptr(let instance):
                let service = known.filter { $0.name == instance }
                let hosts = service.compactMap { if case .srv(_, _, _, let target) = $0.data { target } else { nil } }
                related = service + known.filter { hosts.contains($0.name) }
            case .srv(_, _, _, let target): related = known.filter { $0.name == target }
            default: related = []
            }
            additionals += related.filter { !answers.contains($0) }
        }
        var reply = DNSMessage(isResponse: true, answers: answers, additionals: unique(additionals))
        if isLegacy {
            reply.id = query.id
            reply.questions = query.questions
            reply.answers = reply.answers.map(legacy)
            reply.additionals = reply.additionals.map(legacy)
        }
        return reply
    }

    /// A plain resolver knows no cache-flush bit and must not keep the record for long.
    private static func legacy(_ record: DNSRecord) -> DNSRecord {
        DNSRecord(name: record.name, data: record.data, ttl: min(record.ttl, 10))
    }

    private static func unique(_ records: [DNSRecord]) -> [DNSRecord] {
        var seen: Set<DNSRecord> = []
        return records.filter { seen.insert($0).inserted }
    }
}
