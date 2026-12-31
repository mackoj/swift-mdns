/// A domain name as its labels, without the empty root label. Comparison ignores ASCII case (RFC 6762, section 16).
public struct DNSName: Hashable, Sendable, CustomStringConvertible {
    public var labels: [String]

    public init(labels: [String]) { self.labels = labels }

    /// Splits on every `.`. An instance name that contains a dot needs ``init(labels:)``.
    public init(_ text: String) {
        labels = text.split(separator: ".").map(String.init)
    }

    public static func + (prefix: String, suffix: DNSName) -> DNSName {
        DNSName(labels: [prefix] + suffix.labels)
    }

    public func hasSuffix(_ suffix: DNSName) -> Bool {
        labels.count >= suffix.labels.count
            && DNSName(labels: Array(labels.suffix(suffix.labels.count))) == suffix
    }

    public var description: String { labels.joined(separator: ".") }

    public static func == (a: DNSName, b: DNSName) -> Bool {
        a.labels.count == b.labels.count
            && zip(a.labels, b.labels).allSatisfy { $0.utf8.map(lowercase) == $1.utf8.map(lowercase) }
    }

    public func hash(into hasher: inout Hasher) {
        for label in labels { hasher.combine(label.utf8.map(Self.lowercase)) }
    }

    private static func lowercase(_ byte: UInt8) -> UInt8 {
        (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(byte) ? byte | 0x20 : byte
    }
}
