import MDNS
import MDNSNIO
import Testing

/// Uses the host's real interfaces: two instances in one process find each other through the network stack.
@Suite(.timeLimit(.minutes(1))) struct MulticastDNSTests {
    @Test func findsAServiceAdvertisedOnThisHost() async throws {
        // Given
        let name = "swift-mdns-\(UInt32.random(in: 0 ... .max))"
        let advertiser = try await MulticastDNS()
        let browser = try await MulticastDNS()
        await advertiser.advertise([
            Service(
                instance: name, type: "_swiftmdns._udp", subtypes: ["_t1"], host: name, port: 4242, txt: [("k", "v")])
        ])

        // When
        let browsed = await browser.browse("_swiftmdns._udp", subtype: "_t1").first { $0.service.instance == name }
        let resolved = await browser.resolve(instance: name, type: "_swiftmdns._udp").first { _ in true }

        // Then
        #expect(browsed?.service.port == 4242)
        #expect(browsed?.service.txt == ["k": "v"])
        #expect(browsed?.addresses.isEmpty == false)
        #expect(resolved?.service.instance == name)
        await advertiser.shutdown()
        await browser.shutdown()
    }
}
