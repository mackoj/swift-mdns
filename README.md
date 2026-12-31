# swift-mdns

Multicast DNS ([RFC 6762](https://www.rfc-editor.org/rfc/rfc6762)) and DNS-based Service Discovery
([RFC 6763](https://www.rfc-editor.org/rfc/rfc6763)) in Swift, on every platform SwiftNIO runs on. On Apple platforms
alone, Network.framework may be all you need; this library is for code that also runs on Linux.

- **`MDNS`**: messages, records, a responder and a cache. No I/O, no clock, no dependency.
- **`MDNSNIO`**: the sockets, on [SwiftNIO](https://github.com/apple/swift-nio).

## Usage

```swift
let dns = try await MulticastDNS()

await dns.advertise([Service(instance: "Kitchen", type: "_http._tcp", host: "kitchen-4f2a", port: 8080, txt: [("path", "/")])])

for await found in await dns.browse("_http._tcp") {
    print(found.service.instance, found.addresses, found.service.port)
}
```

It shares port 5353 with the system's own responder. Checked against Bonjour on macOS and Avahi on Linux.

## Limits

- No probing for name conflicts: use instance and host names that are unique, such as random ones.
- An app on iOS, tvOS or visionOS needs the `com.apple.developer.networking.multicast` entitlement.
- A change of network interfaces is not followed: make a new `MulticastDNS`.

## Installation

```swift
.package(url: "https://github.com/mackoj/swift-mdns", from: "0.1.0")
```

Swift 6.2 or later; macOS 13, iOS 16, tvOS 16, watchOS 9, visionOS 1, Linux.

## License

[MIT](LICENSE)
