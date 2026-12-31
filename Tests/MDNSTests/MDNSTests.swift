import Testing

@testable import MDNS

private let printer = Service(
    instance: "Office. 2nd floor", type: "_ipp._tcp", subtypes: ["_color"], host: "printer", port: 631,
    txt: [("rp", "queue"), ("note", "a=b")])
private let addresses = [IPAddress.v4([192, 168, 1, 2]), .v6([0xfe, 0x80] + Array(repeating: 0, count: 13) + [1])]

@Suite struct DNSMessageTests {
    @Test func roundTripsEveryRecordType() throws {
        // Given
        let message = DNSMessage(
            id: 7, isResponse: true,
            questions: [DNSQuestion(name: DNSName("a.local"), type: .any, prefersUnicast: true)],
            answers: printer.records(addresses: addresses),
            additionals: [
                DNSRecord(name: DNSName("b.a.local"), data: .other(type: .init(rawValue: 47), bytes: [1, 2]), ttl: 9)
            ])

        // Then
        #expect(try DNSMessage(parsing: message.encoded()) == message)
    }

    @Test func compressesRepeatedNames() throws {
        let one = DNSMessage(questions: [DNSQuestion(name: DNSName("_ipp._tcp.local"), type: .ptr)])
        let two = DNSMessage(
            questions: one.questions + [DNSQuestion(name: DNSName("_ipp._tcp.local"), type: .srv)])
        // The second name is a two-byte pointer.
        #expect(two.encoded().count == one.encoded().count + 6)
    }

    @Test func rejectsPointerLoops() {
        let header: [UInt8] = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        #expect(throws: DNSParseError.invalidName) {
            try DNSMessage(parsing: header + [0xc0, 12, 0, 12, 0, 1])
        }
        #expect(throws: DNSParseError.invalidName) {
            try DNSMessage(parsing: header + [1, 65, 0xc0, 12, 0, 12, 0, 1])
        }
    }

    @Test func neverCrashesOnDamagedMessages() {
        // Given
        let bytes = DNSMessage(isResponse: true, answers: printer.records(addresses: addresses)).encoded()

        // Then: any truncation and any single damaged byte is parsed or refused.
        for count in 0..<bytes.count { _ = try? DNSMessage(parsing: Array(bytes[..<count])) }
        for index in bytes.indices {
            for value in [0, 0x3f, 0x80, 0xc0, 0xff] as [UInt8] {
                var damaged = bytes
                damaged[index] = value
                _ = try? DNSMessage(parsing: damaged)
            }
        }
    }

    @Test func namesIgnoreCase() {
        #expect(DNSName("Printer.LOCAL") == DNSName("printer.local"))
        #expect(Set([DNSName("A.b"), DNSName("a.B")]).count == 1)
    }
}

@Suite struct ResponderTests {
    @Test func answersABrowseWithAllThatIsNeededToConnect() throws {
        // When
        let query = DNSMessage(questions: [DNSQuestion(name: DNSName("_color._sub._ipp._tcp.local"), type: .ptr)])
        let reply = try #require(Responder.reply(to: query, services: [printer], addresses: addresses))
        var cache = ServiceCache()
        cache.insert(reply, at: 0)

        // Then
        #expect(reply.answers.count == 1)
        #expect(cache.instances(of: "_ipp._tcp", subtype: "_color", at: 1) == ["Office. 2nd floor"])
        let service = try #require(cache.service(instance: "Office. 2nd floor", type: "_ipp._tcp", at: 1))
        #expect(service.port == 631)
        #expect(service.txt == ["rp": "queue", "note": "a=b"])
        #expect(Set(service.addresses) == Set(addresses))
    }

    @Test func staysSilentWhenNothingMatchesOrTheAnswerIsKnown() throws {
        let other = DNSMessage(questions: [DNSQuestion(name: DNSName("_http._tcp.local"), type: .ptr)])
        #expect(Responder.reply(to: other, services: [printer], addresses: addresses) == nil)

        var query = DNSMessage(questions: [DNSQuestion(name: DNSName("_ipp._tcp.local"), type: .ptr)])
        query.answers = try #require(Responder.reply(to: query, services: [printer], addresses: addresses)).answers
        #expect(Responder.reply(to: query, services: [printer], addresses: addresses) == nil)
    }

    @Test func legacyReplyRepeatsTheQuery() throws {
        let query = DNSMessage(id: 99, questions: [DNSQuestion(name: DNSName("printer.local"), type: .a)])
        let reply = try #require(
            Responder.reply(to: query, services: [printer], addresses: addresses, isLegacy: true))
        #expect(reply.id == 99)
        #expect(reply.questions == query.questions)
        #expect(reply.answers.allSatisfy { $0.ttl <= 10 && !$0.cacheFlush })
    }
}

@Suite struct ServiceCacheTests {
    @Test func forgetsOnGoodbyeAndExpiry() {
        // Given
        var cache = ServiceCache()
        cache.insert(Responder.announcement(of: [printer], addresses: addresses), at: 0)
        #expect(cache.service(instance: printer.instance, type: printer.type, at: 119) != nil)
        #expect(cache.service(instance: printer.instance, type: printer.type, at: 121) == nil)

        // When
        cache.insert(Responder.goodbye(to: [printer]), at: 1)

        // Then
        #expect(cache.instances(of: printer.type, at: 2).isEmpty)
        #expect(cache.service(instance: printer.instance, type: printer.type, at: 2) == nil)
    }

    @Test func cacheFlushReplacesOldAddresses() throws {
        // Given
        var cache = ServiceCache()
        cache.insert(Responder.announcement(of: [printer], addresses: addresses), at: 0)

        // When
        cache.insert(Responder.announcement(of: [printer], addresses: [.v4([10, 0, 0, 1])]), at: 10)

        // Then
        let service = try #require(cache.service(instance: printer.instance, type: printer.type, at: 11))
        #expect(service.addresses.filter { if case .v4 = $0 { true } else { false } } == [.v4([10, 0, 0, 1])])
    }

    @Test func asksForWhatIsMissing() {
        // Given
        var cache = ServiceCache()
        cache.insert(Responder.announcement(of: [printer], addresses: []), at: 0)

        // Then
        #expect(
            Set(cache.questions(instance: printer.instance, type: printer.type, at: 1).map(\.type)) == [.a, .aaaa])
        #expect(Set(cache.questions(instance: "x", type: printer.type, at: 1).map(\.type)) == [.srv, .txt])
    }
}
