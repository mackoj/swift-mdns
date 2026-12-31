/// A service found on the network.
public struct DiscoveredService: Hashable, Sendable {
    public var instance: String
    /// Such as `_http._tcp`.
    public var type: String
    public var host: String
    public var port: UInt16
    /// The last value wins when a key repeats. A key without `=` has an empty value.
    public var txt: [String: String]
    public var addresses: [IPAddress]
}

/// The records heard from other hosts, and the services they describe. Time is a parameter, in seconds.
public struct ServiceCache: Sendable {
    private struct Entry: Sendable {
        var record: DNSRecord
        var expiry: Double
        var received: Double
    }

    private var entries: [DNSName: [Entry]] = [:]
    /// A flood of made-up names stops being stored here.
    private static let maximumNames = 4096

    public init() {}

    public mutating func insert(_ message: DNSMessage, at now: Double) {
        guard message.isResponse else { return }
        for record in message.answers + message.additionals {
            var known = (entries[record.name] ?? []).filter { $0.expiry > now && $0.record.data != record.data }
            if record.cacheFlush {
                // Records received within the last second belong to the same announcement (RFC 6762, section 10.2).
                known.removeAll { $0.record.type == record.type && $0.received < now - 1 }
            }
            if record.ttl > 0 {
                known.append(Entry(record: record, expiry: now + Double(record.ttl), received: now))
            }
            if known.isEmpty {
                entries[record.name] = nil
            } else if entries[record.name] != nil || entries.count < Self.maximumNames {
                entries[record.name] = known
            } else {
                entries = entries.compactMapValues { values in
                    let live = values.filter { $0.expiry > now }
                    return live.isEmpty ? nil : live
                }
            }
        }
    }

    private func records(_ name: DNSName, _ type: DNSRecordType, at now: Double) -> [DNSRecord] {
        (entries[name] ?? []).filter { $0.expiry > now && $0.record.type == type }.map(\.record)
    }

    /// The instances of `type`, or of one of its subtypes.
    public func instances(of type: String, subtype: String? = nil, at now: Double) -> [String] {
        records(Self.browseName(type: type, subtype: subtype), .ptr, at: now).compactMap {
            if case .ptr(let target) = $0.data { target.labels.first } else { nil }
        }
    }

    /// The service once its port, host, text and at least one address are known.
    public func service(instance: String, type: String, at now: Double) -> DiscoveredService? {
        let name = instance + Self.browseName(type: type, subtype: nil)
        guard case .srv(_, _, let port, let target)? = records(name, .srv, at: now).last?.data,
            case .txt(let strings)? = records(name, .txt, at: now).last?.data
        else { return nil }
        let addresses = (records(target, .aaaa, at: now) + records(target, .a, at: now)).compactMap {
            switch $0.data {
            case .a(let bytes): IPAddress.v4(bytes)
            case .aaaa(let bytes): IPAddress.v6(bytes)
            default: nil
            }
        }
        guard !addresses.isEmpty else { return nil }
        var txt: [String: String] = [:]
        for string in strings {
            let parts = string.split(separator: UInt8(ascii: "="), maxSplits: 1, omittingEmptySubsequences: false)
            txt[String(decoding: parts[0], as: UTF8.self)] =
                parts.count > 1 ? String(decoding: parts[1], as: UTF8.self) : ""
        }
        return DiscoveredService(
            instance: instance, type: type, host: target.description, port: port, txt: txt, addresses: addresses)
    }

    /// What to ask to complete an instance whose records are only partly known.
    public func questions(instance: String, type: String, at now: Double) -> [DNSQuestion] {
        let name = instance + Self.browseName(type: type, subtype: nil)
        guard case .srv(_, _, _, let target)? = records(name, .srv, at: now).last?.data else {
            return [DNSQuestion(name: name, type: .srv), DNSQuestion(name: name, type: .txt)]
        }
        var questions: [DNSQuestion] = []
        if records(name, .txt, at: now).isEmpty { questions.append(DNSQuestion(name: name, type: .txt)) }
        if records(target, .a, at: now).isEmpty, records(target, .aaaa, at: now).isEmpty {
            questions += [DNSQuestion(name: target, type: .aaaa), DNSQuestion(name: target, type: .a)]
        }
        return questions
    }

    /// The name whose PTR records list the instances.
    public static func browseName(type: String, subtype: String?) -> DNSName {
        DNSName(labels: (subtype.map { [$0, "_sub"] } ?? []) + DNSName(type).labels + ["local"])
    }
}
