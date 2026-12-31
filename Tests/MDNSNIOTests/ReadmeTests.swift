import MDNS
import MDNSNIO

/// The README's snippet, which compiles here.
private func usage() async throws {
    let dns = try await MulticastDNS()

    await dns.advertise([
        Service(instance: "Kitchen", type: "_http._tcp", host: "kitchen-4f2a", port: 8080, txt: [("path", "/")])
    ])

    for await found in await dns.browse("_http._tcp") {
        print(found.service.instance, found.addresses, found.service.port)
    }
}
