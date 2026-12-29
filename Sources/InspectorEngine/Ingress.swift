import Foundation
import InspectorCore
import NIOCore
import NIOPosix

/// The proxy port: HTTP proxy, SOCKS5, the extension's flows, and a small page that helps to set up a device.
struct ProxyIngress: Sendable {
    let handler: ConnectionHandler
    let token: String
    let port: Int
    var network: (@Sendable () -> String?)?
    var devices: VPNDevices?

    func accept(_ stream: ByteStream) async {
        do {
            guard let first = try await stream.read(timeout: .seconds(30)), !first.isEmpty else { return stream.close() }
            await stream.unread(first)
            switch first[first.startIndex] {
            case 5: try await socks(stream)
            // SOCKS4: "refused". Such a client, and one that begins with TLS, would wait for an answer for good.
            case 4:
                try await stream.write(Data([0, 0x5B, 0, 0, 0, 0, 0, 0]))
                stream.close()
            case 0x16: stream.close()
            default: try await http(stream)
            }
        } catch { stream.close() }
    }

    static func isLoopback(_ address: String?) -> Bool { address == "127.0.0.1" || address == "::1" || address == "::ffff:127.0.0.1" }

    /// Private and link-local addresses only: the proxy must not serve the internet when the Mac has a public address.
    static func isLocalNetwork(_ address: String?) -> Bool {
        guard var a = address?.lowercased() else { return false }
        if isLoopback(a) { return true }
        if a.hasPrefix("::ffff:") { a.removeFirst(7) }
        let p = a.split(separator: ".").compactMap { Int($0) }
        if p.count == 4 { return p[0] == 10 || (p[0] == 172 && (16...31).contains(p[1])) || (p[0] == 192 && p[1] == 168) || (p[0] == 169 && p[1] == 254) || (p[0] == 100 && (64...127).contains(p[1])) }
        return a.hasPrefix("fe80:") || a.hasPrefix("fc") || a.hasPrefix("fd")
    }

    static func source(of stream: ByteStream, port: Int) -> TrafficSource {
        guard isLoopback(stream.remoteAddress) else { return device(stream.remoteAddress ?? "unknown") }
        guard let local = stream.channel.remoteAddress?.port, let pid = ProcessLookup.pid(localPort: local, to: port) else { return .unknown }
        return ProcessLookup.source(pid: pid)
    }
    static func device(_ address: String) -> TrafficSource { TrafficSource(name: "Device \(address)", device: address) }

    private func http(_ stream: ByteStream) async throws {
        let reader = StreamReader(stream)
        guard let data = try await reader.readHead(limit: HTTP1.maxHead) else { return stream.close() }
        let head = try HTTP1.request(data)
        let rest = reader.takeBuffered()
        // The address the device reached us at is the one its proxy setting needs.
        var own = stream.channel.localAddress?.ipAddress ?? ""
        if own.hasPrefix("::ffff:") { own.removeFirst(7) }
        let setup = { [own] (target: String) in
            SetupPage.answer(target: target, authority: handler.services.authority, address: own, port: port, network: network?(), devices: devices)
        }
        guard head.method == "CONNECT" else {
            guard ["http://", "https://"].contains(where: head.target.lowercased().hasPrefix), URLComponents(string: head.target)?.host != SetupPage.magicHost else {
                defer { stream.close() }
                return try await stream.write(setup(head.target))
            }
            await stream.unread(data + rest)
            return await handler.handleProxyRequests(stream, source: Self.source(of: stream, port: port), setup: setup)
        }
        guard let (host, target) = Self.hostPort(head.target) else {
            try await stream.write("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            return stream.close()
        }
        var source: TrafficSource, address: String?
        if let sent = head.headers.first(FlowHeaders.token) {
            guard sent == token, Self.isLoopback(stream.remoteAddress) else { return stream.close() }
            if host == FlowHeaders.controlHost {
                // The extension's lifeline: open as long as the engine runs.
                try await stream.write("HTTP/1.1 200 Connection established\r\n\r\n")
                while try await stream.read() != nil {}
                return stream.close()
            }
            let pid = head.headers.first(FlowHeaders.pid).flatMap { Int32($0) } ?? 0
            source = ProcessLookup.source(pid: pid, signingID: head.headers.first(FlowHeaders.signingID))
            address = head.headers.first(FlowHeaders.address)
            if host == FlowHeaders.datagramHost {
                try await stream.write("HTTP/1.1 200 Connection established\r\n\r\n")
                await stream.unread(rest)
                await datagrams(stream, source: source, name: address)
                return stream.close()
            }
        } else {
            source = Self.source(of: stream, port: port)
        }
        // A client that waits for the answer before it speaks also needs it when the server turns out not to exist.
        try await stream.write("HTTP/1.1 200 Connection established\r\n\r\n")
        await stream.unread(rest)
        await handler.handle(stream, source: source, host: host, port: target, address: address)
    }

    /// Copies of what one UDP socket of an app sends and gets, until it is closed. `name` is the host the app asked for, if macOS told.
    private func datagrams(_ stream: ByteStream, source: TrafficSource, name: String?) async {
        let recorder = handler.services.recorder, reader = StreamReader(stream), lookups = LookupLog(recorder)
        var logs: [String: DatagramLog?] = [:], first: String?
        while let head = try? await reader.readExactly(DatagramCopy.headSize), let rest = try? await reader.readExactly(DatagramCopy.rest(head)) {
            let d = DatagramCopy(head: head, rest: rest), flow = Data("\(d.address) \(d.port)".utf8), key = "\(d.address) \(d.port)"
            let settings = handler.services.settings(), scope = settings.scope
            guard settings.tls.recordsUDP else {
                // Switched off meanwhile. The extension cannot give the socket back to the app, but nothing of it is kept any more.
                for log in logs.values { log?.finish() }
                logs = [:]
                lookups.closeAll()
                continue
            }
            if d.port == 53 {
                if d.fromApp { lookups.asked(d.data, flow: flow, source: source, server: d.address, scope: scope) } else { lookups.answered(d.data, flow: flow) }
                continue
            }
            if logs[key] == nil {
                // An app that looks for others asks many addresses.
                guard logs.count < 256 else { continue }
                if first == nil { first = d.address }
                let host = d.address == first ? name.flatMap { $0.isEmpty ? nil : $0 } ?? d.address : d.address
                if case .inspect = scope.decide(source: source, host: host, port: d.port) {
                    logs[key] = .some(DatagramLog(recorder, source: source, host: host, address: d.address, port: d.port))
                } else { logs[key] = .some(nil) }
            }
            logs[key]??.add(d.data, fromClient: d.fromApp)
        }
        for log in logs.values { log?.finish() }
        lookups.closeAll()
    }

    static func hostPort(_ s: String) -> (String, Int)? {
        guard let colon = s.lastIndex(of: ":"), let port = Int(s[s.index(after: colon)...]), (1...65535).contains(port) else { return nil }
        let host = s[..<colon].trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        return host.isEmpty ? nil : (host, port)
    }

    private func socks(_ stream: ByteStream) async throws {
        let reader = StreamReader(stream)
        let greeting = try await reader.readExactly(2)
        let methods = try await reader.readExactly(Int(greeting[1]))
        guard methods.contains(0) else { try await stream.write(Data([5, 0xFF])); return stream.close() }
        try await stream.write(Data([5, 0]))
        let head = try await reader.readExactly(4)
        let host: String
        switch head[3] {
        case 1: host = try await reader.readExactly(4).map(String.init).joined(separator: ".")
        case 3:
            let n = try await reader.readExactly(1)[0]
            host = String(decoding: try await reader.readExactly(Int(n)), as: UTF8.self)
        case 4:
            let b = [UInt8](try await reader.readExactly(16))
            host = stride(from: 0, to: 16, by: 2).map { String(Int(b[$0]) << 8 | Int(b[$0 + 1]), radix: 16) }.joined(separator: ":")
        default: return stream.close()
        }
        let p = try await reader.readExactly(2)
        guard head[1] == 1 else { try await stream.write(Data([5, 7, 0, 1, 0, 0, 0, 0, 0, 0])); return stream.close() }
        try await stream.write(Data([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]))
        await stream.unread(reader.takeBuffered())
        await handler.handle(stream, source: Self.source(of: stream, port: port), host: host, port: Int(p[0]) << 8 | Int(p[1]))
    }
}

/// The page a phone or an emulator opens to get the certificate.
public enum SetupPage {
    /// Works through the proxy without knowing the Mac's address.
    public static let magicHost = "inspector.setup"

    static func answer(target: String, authority: Authority, address: String, port: Int, network known: String? = nil, devices: VPNDevices? = nil) -> Data {
        let url = URLComponents(string: target)
        if let path = url?.path, path.hasPrefix("/vpn/") {
            // Only who has the link gets the secret.
            let isProfile = path.hasSuffix(".mobileconfig"), token = String(path.dropFirst(5).dropLast(isProfile ? 13 : 0))
            guard let device = devices?.device(token: token), !address.isEmpty else { return answer(target: "/nothing", authority: authority, address: address, port: port) }
            if isProfile { return response("application/x-apple-aspen-config", vpnConfig(authority, device, address: address), file: "traffic-inspector-vpn.mobileconfig") }
            return response("text/html; charset=utf-8", Data(vpnPage(authority, device, address: address).utf8))
        }
        switch url?.path ?? "/" {
        case "/ca.pem": return response("application/x-pem-file", Data(authority.pem.utf8), file: "traffic-inspector-ca.pem")
        case "/ca.crt", "/ca.cer": return response("application/x-x509-ca-cert", authority.der, file: "traffic-inspector-ca.crt")
        case "/ca.mobileconfig": return response("application/x-apple-aspen-config", mobileConfig(authority), file: "traffic-inspector-certificate.mobileconfig")
        case "/proxy.mobileconfig":
            // As a form sends it: a space is a plus.
            let sent = url?.percentEncodedQueryItems?.first { $0.name == "network" }?.value?.replacingOccurrences(of: "+", with: " ").removingPercentEncoding
            guard let network = sent, (1...32).contains(network.utf8.count), !address.isEmpty else {
                let text = "The name of a Wi-Fi network has 1 to 32 bytes. Go back and enter it."
                return Data("HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: \(text.utf8.count)\r\nConnection: close\r\n\r\n\(text)".utf8)
            }
            return response("application/x-apple-aspen-config", proxyConfig(authority, network: network, address: address, port: port), file: "traffic-inspector-proxy.mobileconfig")
        case "/": return response("text/html; charset=utf-8", Data(page(authority, network: known).utf8))
        default: return Data("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
        }
    }

    private static func response(_ type: String, _ body: Data, file: String? = nil) -> Data {
        let disposition = file.map { "Content-Disposition: attachment; filename=\"\($0)\"\r\n" } ?? ""
        return Data("HTTP/1.1 200 OK\r\nContent-Type: \(type)\r\nContent-Length: \(body.count)\r\n\(disposition)Cache-Control: no-store\r\nConnection: close\r\n\r\n".utf8) + body
    }

    // What the device shows in its settings. Each says whose it is and what it does; the pages use the same words.
    static let certificateProfile = "Traffic Inspector: certificate"
    static let proxyProfile = "Traffic Inspector: Wi-Fi proxy"
    static let vpnProfile = "Traffic Inspector: VPN and certificate"
    static let vpnName = "Traffic Inspector VPN"

    /// An iOS profile with the certificate. The same authority always gives the same identifiers, so installing again replaces it.
    static func mobileConfig(_ authority: Authority) -> Data {
        let id = identifier(authority)
        let payload: [String: Any] = ["PayloadType": "com.apple.security.root", "PayloadVersion": 1, "PayloadIdentifier": "traffic-inspector.ca.\(id)",
                                      "PayloadUUID": uuid(id, "a"), "PayloadDisplayName": authority.info.name, "PayloadContent": authority.der]
        let root: [String: Any] = ["PayloadType": "Configuration", "PayloadOrganization": "Traffic Inspector", "PayloadVersion": 1, "PayloadIdentifier": "traffic-inspector.\(id)", "PayloadUUID": uuid(id, "b"),
                                   "PayloadDisplayName": certificateProfile,
                                   "PayloadDescription": "Lets Traffic Inspector on your Mac read this device's encrypted traffic. Remove it when you are done.",
                                   "PayloadContent": [payload]]
        return (try? PropertyListSerialization.data(fromPropertyList: root, format: .xml, options: 0)) ?? Data()
    }

    /// An iOS profile that sends one Wi-Fi network's traffic here. Apart from the certificate, so that it can be removed alone.
    /// Without the network's password: this page is not encrypted.
    static func proxyConfig(_ authority: Authority, network: String, address: String, port: Int) -> Data {
        let id = identifier(authority)
        let payload: [String: Any] = ["PayloadType": "com.apple.wifi.managed", "PayloadVersion": 1, "PayloadIdentifier": "traffic-inspector.wifi.\(id)",
                                      "PayloadUUID": uuid(id, "c"), "PayloadDisplayName": "Traffic Inspector: Wi-Fi with proxy", "SSID_STR": network, "HIDDEN_NETWORK": false, "AutoJoin": true,
                                      "EncryptionType": "Any", "ProxyType": "Manual", "ProxyServer": address, "ProxyServerPort": port]
        let root: [String: Any] = ["PayloadType": "Configuration", "PayloadOrganization": "Traffic Inspector", "PayloadVersion": 1, "PayloadIdentifier": "traffic-inspector.proxy.\(id)", "PayloadUUID": uuid(id, "d"),
                                   "PayloadDisplayName": proxyProfile,
                                   "PayloadDescription": "Sends this device's traffic in the network “\(network)” through Traffic Inspector at \(address):\(port). Remove it when you are done.",
                                   "PayloadContent": [payload]]
        return (try? PropertyListSerialization.data(fromPropertyList: root, format: .xml, options: 0)) ?? Data()
    }

    /// An iOS and macOS profile with everything one device needs: the VPN and the certificate.
    static func vpnConfig(_ authority: Authority, _ device: VPNDevice, address: String) -> Data {
        let id = device.id.uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        // The strongest that all supported systems have. Renewed once a day.
        let security: [String: Any] = ["EncryptionAlgorithm": "AES-256-GCM", "IntegrityAlgorithm": "SHA2-256", "DiffieHellmanGroup": 19, "LifeTimeInMinutes": 1440]
        let ike: [String: Any] = ["RemoteAddress": address, "RemoteIdentifier": "traffic-inspector", "LocalIdentifier": device.identifier, "AuthenticationMethod": "SharedSecret", "SharedSecret": device.secret,
                                  "ExtendedAuthEnabled": 0, "DeadPeerDetectionRate": "High", "DisableMOBIKE": 1, "DisableRedirect": 1, "EnablePFS": 1, "MTU": TunnelNetwork.mtu,
                                  "IKESecurityAssociationParameters": security, "ChildSecurityAssociationParameters": security]
        let vpn: [String: Any] = ["PayloadType": "com.apple.vpn.managed", "PayloadVersion": 1, "PayloadIdentifier": "traffic-inspector.vpn.\(id).tunnel", "PayloadUUID": uuid(id, "e"),
                                  "PayloadDisplayName": vpnName, "UserDefinedName": vpnName, "VPNType": "IKEv2", "IKEv2": ike, "IPv4": ["OverridePrimary": 1]]
        let certificate: [String: Any] = ["PayloadType": "com.apple.security.root", "PayloadVersion": 1, "PayloadIdentifier": "traffic-inspector.vpn.\(id).ca", "PayloadUUID": uuid(id, "f"),
                                          "PayloadDisplayName": authority.info.name, "PayloadContent": authority.der]
        let root: [String: Any] = ["PayloadType": "Configuration", "PayloadOrganization": "Traffic Inspector", "PayloadVersion": 1, "PayloadIdentifier": "traffic-inspector.vpn.\(id)", "PayloadUUID": uuid(id, "9"),
                                   "PayloadDisplayName": vpnProfile,
                                   "PayloadDescription": "Sends this device's traffic through Traffic Inspector at \(address), which can then read it. Remove it when you are done.",
                                   "PayloadContent": [certificate, vpn]]
        return (try? PropertyListSerialization.data(fromPropertyList: root, format: .xml, options: 0)) ?? Data()
    }

    private static func identifier(_ authority: Authority) -> String { authority.info.fingerprint.prefix(32).lowercased() }
    private static func uuid(_ id: String, _ salt: Character) -> String {
        let h = String(salt) + id.dropFirst()
        return [h.prefix(8), h.dropFirst(8).prefix(4), h.dropFirst(12).prefix(4), h.dropFirst(16).prefix(4), h.dropFirst(20)].joined(separator: "-").uppercased()
    }

    private static func escaped(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;", options: .literal).replacingOccurrences(of: "<", with: "&lt;", options: .literal).replacingOccurrences(of: ">", with: "&gt;", options: .literal).replacingOccurrences(of: "\"", with: "&quot;", options: .literal)
    }

    private static let head = """
        <!doctype html><meta name=viewport content="width=device-width,initial-scale=1"><title>Traffic Inspector</title>
        <style>:root{color-scheme:light dark}body{font:17px/1.5 -apple-system,Roboto,sans-serif;max-width:34em;margin:2em auto;padding:0 1em}
        a.b,button{box-sizing:border-box;width:100%;border:0;font:inherit;display:block;padding:.8em 1em;margin:.6em 0;border-radius:.6em;background:#0a64d8;color:#fff;text-decoration:none;text-align:center}code{word-break:break-all}input{box-sizing:border-box;width:100%;font:inherit;padding:.6em}</style>
        """

    /// For the one device that has the link.
    private static func vpnPage(_ authority: Authority, _ device: VPNDevice, address: String) -> String {
        """
        \(head)
        <h1>\(escaped(device.name))</h1><p>Only on a device of your own that you use for testing: the Mac can then read its encrypted traffic.</p>
        <h2>iPhone, iPad, Mac</h2><a class=b href="\(device.path).mobileconfig">Get the VPN profile</a>
        <ol><li>iPhone, iPad: Settings → General → VPN &amp; Device Management → install <b>\(vpnProfile)</b>. Mac: open the file, then System Settings → General → Device Management.
        <li>iPhone, iPad: Settings → General → About → Certificate Trust Settings → turn on <b>\(authority.info.name)</b>.
        <li>Settings → VPN → turn on <b>\(vpnName)</b>. If you installed <b>\(proxyProfile)</b> before, remove it.</ol>
        <h2>Android 13 or later</h2>
        <ol><li>Settings → search for “VPN” → add one with these values:</ol>
        <p>Name: <code>\(vpnName)</code><br>Type: <b>IKEv2/IPSec PSK</b><br>Server address: <code>\(address)</code><br>IPSec identifier: <code>\(device.identifier)</code><br>Pre-shared key: <code>\(device.secret)</code></p>
        <a class=b href="/ca.crt">Get the certificate</a><p>Settings → search for “CA certificate” → install the file <b>traffic-inspector-ca.crt</b>; if asked for a name, use <b>Traffic Inspector</b>. Browsers accept it, most other apps do not.</p>
        <h2>Linux</h2><p>strongSwan or NetworkManager: IKEv2 with a pre-shared key and the values above, remote identity <code>traffic-inspector</code>, a virtual address, and all traffic (0.0.0.0/0).</p>
        <p>This page shows a secret: do not pass the link on. While the inspector is not running, turn the VPN off.</p>
        """
    }

    private static func page(_ authority: Authority, network: String?) -> String {
        """
        \(head)
        <h1>Set up this device</h1><p>Only on a device of your own that you use for testing: the Mac can then read its encrypted traffic.</p>
        <h2>iPhone, iPad</h2><h3>1. Certificate</h3><a class=b href="/ca.mobileconfig">Get the certificate profile</a>
        <ol><li>Settings → General → VPN &amp; Device Management → install <b>\(certificateProfile)</b>.<li>Settings → General → About → Certificate Trust Settings → turn on <b>\(authority.info.name)</b>.</ol>
        <h3>2. Proxy</h3><p>\(network == nil ? "Name of the Wi-Fi network this device is in, exactly as in Settings → Wi-Fi:" : "For this Wi-Fi network, the one the Mac is in. Change the name if this device is in another:")</p>
        <form action="/proxy.mobileconfig"><input name=network value="\(escaped(network ?? ""))" required maxlength=32 autocapitalize=off autocorrect=off autocomplete=off spellcheck=false><button>Get the proxy profile</button></form>
        <p>Install <b>\(proxyProfile)</b> like the first one; iOS may ask for the password of the network. Or set it by hand: Settings → Wi-Fi → ⓘ → Configure Proxy → Manual. A network without a password must be set by hand.</p>
        <p>While the inspector is not running, this device has no internet in that network: remove <b>\(proxyProfile)</b> when you are done.</p>
        <h2>Android</h2><a class=b href="/ca.crt">Get the certificate</a>
        <ol><li>Settings → search for “CA certificate” → install the file <b>traffic-inspector-ca.crt</b>; if asked for a name, use <b>Traffic Inspector</b>.<li>Apps accept it only when they allow user certificates: browsers do, most others only in debug builds.</ol>
        <h2>Windows, Linux</h2><a class=b href="/ca.pem">Get the PEM file</a>
        <h2>Check</h2><p>The certificate's SHA-256 must match the one in the app:</p><code>\(authority.info.fingerprint)</code>
        <p>When you are done, remove the certificate and the proxy setting.</p>
        """
    }
}
