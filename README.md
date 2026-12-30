# swift-tls

HTTPS and WebSockets for Swift, with TLS 1.3 and all it needs written in Swift: no URLSession, no Security framework, no OpenSSL. It is strictly memory-safe and works in Embedded Swift.

```swift
import TLS

let answer = try HTTPSClient.send(url: "https://example.com/photos.json")
print(answer.statusCode, answer.body.count)
```

```swift
var socket = try WebSocketConnection(url: "wss://example.com/live")
try socket.sendText("hello")
while let message = try socket.receive(timeoutMilliseconds: 30_000) {
    switch message {
    case .text(let text): show(text)
    case .binary(let bytes): read(bytes)
    case .close(let code, let reason): return leave(code, reason)
    }
}
```

These calls wait, so make them where waiting is fine.

| Module | What it has |
| --- | --- |
| `TLS` | `HTTPSClient`, `WebSocketConnection`, `TLSConnection`, and `LoginListener` for logging in with a browser |
| `TLSCore` | The protocol without a network: bytes go in, bytes and events come out. For clients and servers, and the first keys of QUIC |
| `TLSTypes` | The names of what is negotiated |

## What you can count on

- **What isn't whole is an error.** A response that was cut on the way never looks like a short one.
- **Certificates are checked**, also for whether they are valid today, whether they are for this host, and whether they are for servers. The roots are those of the system. A key can be pinned.
- **Secrets stay where they belong.** When a server leads to another host, `Authorization`, cookies and your own fields aren't sent there. What has a line break in it isn't sent at all.
- **There are limits**: for how large a response may be, also unpacked, and for messages, frames and heads.
- **It survives what others send.** The tests change every byte of a handshake and send thousands of random ones.
- **Keys last against tomorrow's computers**, if you want: `enablePostQuantumHybrid` agrees on them with X25519 and ML-KEM-768 together.

It speaks TLS 1.3 and HTTP/1.1, with a new connection for each request. It doesn't resume sessions, and doesn't ask whether a certificate was revoked. Nobody from outside has looked at it yet: for what a lot depends on, take the system's.

## Logging in

```swift
let login = try LoginListener()
Browser.open("https://example.com/authorize?response_type=code&client_id=…&redirect_uri=\(login.redirect)&state=\(login.state)&code_challenge=\(login.challenge)&code_challenge_method=S256")
if let code = login.waitForCode(appName: "My App") { ask(for: code, login.verifier) }
```

Only the page that was opened can log in, since it alone knows `state`, and only you can use the code, since you alone know `verifier`.

## Add it

```swift
.package(url: "https://github.com/414141x0/swift-tls.git", .upToNextMinor(from: "0.1.0"))
```

Needs Swift 6.4 and macOS, iOS, tvOS or visionOS 27. `swift test` needs no internet, `Tools/audit.sh` does. It stands on [swift-cryptography](https://github.com/414141x0/swift-cryptography) and [swift-cg](https://github.com/414141x0/swift-cg), which unpacks gzip and Brotli.

## Licence

MIT, see [LICENSE](LICENSE).
