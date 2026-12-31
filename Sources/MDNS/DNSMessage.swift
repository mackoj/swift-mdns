/// A DNS message as mDNS uses it (RFC 1035, section 4; RFC 6762, section 18).
public struct DNSMessage: Hashable, Sendable {
    /// Zero, except in a reply to a legacy unicast query, which repeats the query's.
    public var id: UInt16
    public var isResponse: Bool
    public var questions: [DNSQuestion]
    public var answers: [DNSRecord]
    public var additionals: [DNSRecord]

    public init(
        id: UInt16 = 0, isResponse: Bool = false, questions: [DNSQuestion] = [], answers: [DNSRecord] = [],
        additionals: [DNSRecord] = []
    ) {
        self.id = id
        self.isResponse = isResponse
        self.questions = questions
        self.answers = answers
        self.additionals = additionals
    }
}

public struct DNSQuestion: Hashable, Sendable {
    public var name: DNSName
    public var type: DNSRecordType
    /// The QU bit: the sender accepts a reply sent to it alone.
    public var prefersUnicast: Bool

    public init(name: DNSName, type: DNSRecordType, prefersUnicast: Bool = false) {
        self.name = name
        self.type = type
        self.prefersUnicast = prefersUnicast
    }
}

public struct DNSRecordType: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }

    public static let a = Self(rawValue: 1)
    public static let ptr = Self(rawValue: 12)
    public static let txt = Self(rawValue: 16)
    public static let aaaa = Self(rawValue: 28)
    public static let srv = Self(rawValue: 33)
    public static let any = Self(rawValue: 255)
}

public struct DNSRecord: Hashable, Sendable {
    public enum Data: Hashable, Sendable {
        /// 4 bytes.
        case a([UInt8])
        /// 16 bytes.
        case aaaa([UInt8])
        case ptr(DNSName)
        case srv(priority: UInt16, weight: UInt16, port: UInt16, target: DNSName)
        /// Each entry is one `key=value` string, 255 bytes at most.
        case txt([[UInt8]])
        case other(type: DNSRecordType, bytes: [UInt8])
    }

    public var name: DNSName
    public var data: Data
    /// Seconds. Zero says goodbye.
    public var ttl: UInt32
    /// The record replaces every cached record of the same name and type.
    public var cacheFlush: Bool

    public init(name: DNSName, data: Data, ttl: UInt32, cacheFlush: Bool = false) {
        self.name = name
        self.data = data
        self.ttl = ttl
        self.cacheFlush = cacheFlush
    }

    public var type: DNSRecordType {
        switch data {
        case .a: .a
        case .aaaa: .aaaa
        case .ptr: .ptr
        case .srv: .srv
        case .txt: .txt
        case .other(let type, _): type
        }
    }
}

public enum DNSParseError: Error, Hashable, Sendable {
    case truncated
    /// A label with a reserved type, a compression pointer that doesn't point backwards, or a name over 255 bytes.
    case invalidName
    case invalidRecord
}

// MARK: Decoding

extension DNSMessage {
    public init(parsing bytes: [UInt8]) throws(DNSParseError) {
        var reader = Reader(bytes: bytes)
        id = try reader.uint16()
        let flags = try reader.uint16()
        isResponse = flags & 0x8000 != 0
        let counts = (try reader.uint16(), try reader.uint16(), try reader.uint16(), try reader.uint16())
        questions = []
        for _ in 0..<counts.0 {
            let name = try reader.name()
            let type = DNSRecordType(rawValue: try reader.uint16())
            questions.append(DNSQuestion(name: name, type: type, prefersUnicast: try reader.uint16() & 0x8000 != 0))
        }
        answers = try reader.records(counts.1)
        _ = try reader.records(counts.2)
        additionals = try reader.records(counts.3)
    }
}

private struct Reader {
    let bytes: [UInt8]
    var offset = 0

    mutating func uint8() throws(DNSParseError) -> UInt8 {
        guard offset < bytes.count else { throw .truncated }
        defer { offset += 1 }
        return bytes[offset]
    }

    mutating func uint16() throws(DNSParseError) -> UInt16 {
        let high = try uint8()
        return UInt16(high) << 8 | UInt16(try uint8())
    }

    mutating func take(_ count: Int) throws(DNSParseError) -> [UInt8] {
        guard bytes.count - offset >= count else { throw .truncated }
        defer { offset += count }
        return Array(bytes[offset..<offset + count])
    }

    mutating func name() throws(DNSParseError) -> DNSName {
        var labels: [String] = []
        var length = 0
        var resume: Int?
        // Every pointer must go before the last one, so a hostile message can't loop.
        var limit = offset
        while true {
            let count = try uint8()
            switch count >> 6 {
            case 0:
                if count == 0 {
                    if let resume { offset = resume }
                    return DNSName(labels: labels)
                }
                length += Int(count) + 1
                guard length < 255 else { throw .invalidName }
                labels.append(String(decoding: try take(Int(count)), as: UTF8.self))
            case 3:
                let target = Int(count & 0x3f) << 8 | Int(try uint8())
                if resume == nil { resume = offset }
                guard target < limit else { throw .invalidName }
                limit = target
                offset = target
            default: throw .invalidName
            }
        }
    }

    mutating func records(_ count: UInt16) throws(DNSParseError) -> [DNSRecord] {
        var records: [DNSRecord] = []
        for _ in 0..<count {
            let name = try name()
            let type = DNSRecordType(rawValue: try uint16())
            let recordClass = try uint16()
            let ttl = UInt32(try uint16()) << 16 | UInt32(try uint16())
            let length = Int(try uint16())
            let end = offset + length
            guard end <= bytes.count else { throw .truncated }
            let data: DNSRecord.Data
            switch type {
            case .a where length == 4: data = .a(try take(4))
            case .aaaa where length == 16: data = .aaaa(try take(16))
            case .ptr: data = .ptr(try self.name())
            case .srv:
                data = .srv(
                    priority: try uint16(), weight: try uint16(), port: try uint16(), target: try self.name())
            case .txt:
                var strings: [[UInt8]] = []
                while offset < end {
                    let string = try take(Int(try uint8()))
                    if !string.isEmpty { strings.append(string) }
                }
                data = .txt(strings)
            case .a, .aaaa: throw .invalidRecord
            default: data = .other(type: type, bytes: try take(length))
            }
            guard offset == end else { throw .invalidRecord }
            records.append(DNSRecord(name: name, data: data, ttl: ttl, cacheFlush: recordClass & 0x8000 != 0))
        }
        return records
    }
}

// MARK: Encoding

extension DNSMessage {
    public func encoded() -> [UInt8] {
        var writer = Writer()
        writer.uint16(id)
        // A response is authoritative (RFC 6762, section 18.4).
        writer.uint16(isResponse ? 0x8400 : 0)
        writer.uint16(UInt16(questions.count))
        writer.uint16(UInt16(answers.count))
        writer.uint16(0)
        writer.uint16(UInt16(additionals.count))
        for question in questions {
            writer.name(question.name)
            writer.uint16(question.type.rawValue)
            writer.uint16(question.prefersUnicast ? 0x8001 : 1)
        }
        for record in answers + additionals { writer.record(record) }
        return writer.bytes
    }
}

private struct Writer {
    var bytes: [UInt8] = []
    private var offsets: [[String]: Int] = [:]

    init() {}

    mutating func uint16(_ value: UInt16) {
        bytes.append(UInt8(value >> 8))
        bytes.append(UInt8(truncatingIfNeeded: value))
    }

    mutating func name(_ name: DNSName) {
        var rest = name.labels[...]
        while let label = rest.first {
            if let offset = offsets[Array(rest)] {
                uint16(0xc000 | UInt16(offset))
                return
            }
            if bytes.count < 0x4000 { offsets[Array(rest)] = bytes.count }
            // A label holds 63 bytes at most (RFC 1035, section 2.3.4).
            let utf8 = label.utf8.prefix(63)
            bytes.append(UInt8(utf8.count))
            bytes.append(contentsOf: utf8)
            rest = rest.dropFirst()
        }
        bytes.append(0)
    }

    mutating func record(_ record: DNSRecord) {
        name(record.name)
        uint16(record.type.rawValue)
        uint16(record.cacheFlush ? 0x8001 : 1)
        uint16(UInt16(truncatingIfNeeded: record.ttl >> 16))
        uint16(UInt16(truncatingIfNeeded: record.ttl))
        let lengthOffset = bytes.count
        uint16(0)
        switch record.data {
        case .a(let address), .aaaa(let address): bytes.append(contentsOf: address)
        case .ptr(let target): name(target)
        case .srv(let priority, let weight, let port, let target):
            uint16(priority)
            uint16(weight)
            uint16(port)
            name(target)
        case .txt(let strings):
            // An empty TXT record holds one empty string (RFC 6763, section 6.1).
            for string in strings.isEmpty ? [[]] : strings {
                bytes.append(UInt8(min(string.count, 255)))
                bytes.append(contentsOf: string.prefix(255))
            }
        case .other(_, let data): bytes.append(contentsOf: data)
        }
        let length = UInt16(bytes.count - lengthOffset - 2)
        bytes[lengthOffset] = UInt8(length >> 8)
        bytes[lengthOffset + 1] = UInt8(truncatingIfNeeded: length)
    }
}
