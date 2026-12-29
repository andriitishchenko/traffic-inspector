import Foundation

/// Something readable inside a message that was written in base64, hex, percent signs or compressed. No key is needed to read these;
/// what is really encrypted stays unread.
public struct EncodedValue: Sendable, Identifiable {
    public let id: Int
    /// "Request header X-Data", "Response body: payload"; one inside another: "… → field".
    public let place: String
    /// From the outside in: base64, gzip.
    public let steps: [String]
    public let data: Data
    /// Told from the first bytes.
    public let type: String
}

public enum Encoded {
    private static let deepest = 4
    private static let mostUnpacked = 16 << 20
    /// What one search may unpack in all: a page of 4 MB can hold hundreds of pieces of 16 MB each.
    private final class Room { var left = 64 << 20 }

    // MARK: Looking for a word

    /// Whether `word` is in the bytes, as it is or inside anything that can be decoded. Many times faster than making text of them first.
    static func contains(_ word: String, in data: Data) -> Bool {
        let wanted = word.utf8.map(lower)
        guard !wanted.isEmpty else { return true }
        return contains(wanted, word, data, 0, Room())
    }

    private static func contains(_ wanted: [UInt8], _ word: String, _ data: Data, _ depth: Int, _ room: Room) -> Bool {
        if holds(data, wanted) { return true }
        guard depth < deepest else { return false }
        // In a picture or an archive a percent sign means nothing.
        if isText(TextDecoding.start(of: data, 4096)), let plain = unescaped(data), contains(wanted, word, plain, depth + 1, room) { return true }
        if let (_, inner) = unpacked(data, room), contains(wanted, word, inner, depth + 1, room) { return true }
        let type = FileInspector.detectType(data)
        if type == "application/pdf" || type.contains("openxmlformats") {
            return FileInspector.text(data, type: type)?.range(of: word, options: .caseInsensitive) != nil
        }
        if type == "application/zip" { return FileInspector.unzipped(data).contains { contains(wanted, word, $0, depth + 1, room) } }
        return runs(data, atLeast: (wanted.count * 4 + 2) / 3) { run in
            run.readings.contains { letters in
                if let d = hex(letters), contains(wanted, word, d, depth + 1, room) { return true }
                // A path or a prefix glued to it shifts the start. Long ones stand alone.
                for shift in 0..<(letters.count > 1 << 16 ? 1 : 4) {
                    guard let d = base64(letters.dropFirst(shift)) else { continue }
                    if holds(d, wanted) { return true }
                    if let inner = unpacked(d, room)?.data ?? (shift == 0 ? rawInflated(d, room) : nil), contains(wanted, word, inner, depth + 1, room) { return true }
                    if isPlausible(d), contains(wanted, word, d, depth + 1, room) { return true }
                }
                return false
            }
        }
    }

    private static func lower(_ b: UInt8) -> UInt8 { b >= 0x41 && b <= 0x5A ? b | 0x20 : b }

    private static func holds(_ data: Data, _ wanted: [UInt8]) -> Bool {
        guard let first = wanted.first, data.count >= wanted.count else { return false }
        return data.withUnsafeBytes { bytes in
            wanted.withUnsafeBufferPointer { w in
                for i in 0...(bytes.count - w.count) where lower(bytes[i]) == first {
                    var n = 1
                    while n < w.count, lower(bytes[i + n]) == w[n] { n += 1 }
                    if n == w.count { return true }
                }
                return false
            }
        }
    }

    // MARK: Listing what there is

    /// Of each body the first 4 MB; web tokens are left out, they have a place of their own.
    public static func find(in e: Exchange, request: Data, response: Data) -> [EncodedValue] { find(in: e, request: request, response: response, title: nil) }
    private static func find(in e: Exchange, request: Data, response: Data, title only: String?) -> [EncodedValue] {
        var found: [EncodedValue] = [], seen: Set<Data> = []
        let room = Room()
        let bodies = (isReadable(request) ? request : Data(), isReadable(response) ? response : Data())
        let tokens = only != nil ? [] : Set(WebToken.find(in: e, request: bodies.0, response: bodies.1).flatMap { $0.raw.split(separator: ".").map { Data($0.utf8) } })

        func add(_ d: Data, _ place: String, _ steps: [String]) {
            guard found.count < 100, seen.insert(d).inserted else { return }
            let type = FileInspector.detectType(d)
            found.append(EncodedValue(id: found.count, place: place, steps: steps, data: d, type: type))
            if steps.count < deepest, isText(d) { look(d, place + " →", steps) }
        }
        func look(_ d: Data, _ place: String, _ outer: [String] = []) {
            _ = runs(d, atLeast: 16) { run in
                guard !tokens.contains(Data(run.characters)) else { return false }
                for (n, letters) in run.readings.enumerated() {
                    guard letters.count >= 16, let (steps, inner) = decoded(letters, room) else { continue }
                    let name = n == 2 ? nil : WebToken.field(before: Substring(String(decoding: d.prefix(run.start).suffix(200), as: UTF8.self)))
                    add(inner, name.map { "\(place)\(place.hasSuffix("→") ? "" : ":") \($0)" } ?? place, outer + steps)
                    if n == 0 { break }
                }
                return found.count >= 100
            }
        }
        look(Data(e.path.utf8), "URL path")
        for q in e.queryItems { look(Data(q.value.utf8), "URL parameter \(q.name)") }
        for side in Side.allCases {
            let title = side == .request ? "Request" : "Response", bodyTitle = only ?? title + " body", m = e.message(side)
            for h in m.headers + m.trailers { look(unescaped(Data(h.value.utf8)) ?? Data(h.value.utf8), "\(title) header \(h.name)") }
            let body = side == .request ? request : response
            guard !body.isEmpty, !e.proto.isMail else { continue }
            let type = m.contentType?.lowercased() ?? ""
            if let (step, inner) = unpacked(body, room) { add(inner, bodyTitle, [step]) }
            else if type.contains("x-www-form-urlencoded") {
                for f in FormData.urlEncoded(String(decoding: body.prefix(limit), as: UTF8.self)) { look(Data(f.value.utf8), "\(bodyTitle): \(f.name)") }
            } else if isReadable(body) { look(Data(body.prefix(limit)), bodyTitle) }
        }
        return found
    }
    /// The encoded values in one message of a connection.
    public static func find(inMessage data: Data) -> [EncodedValue] {
        find(in: Exchange(flowID: UUID(), source: .unknown, proto: .stream, interception: .plaintext, scheme: "", host: "", port: 0, method: "", target: ""),
             request: data, response: Data(), title: "Message")
    }
    private static let limit = 4 << 20

    /// The readable content of one run of letters, or nil when it is only a word, a number or a random key.
    private static func decoded(_ run: ArraySlice<UInt8>, _ room: Room) -> (steps: [String], data: Data)? {
        func open(_ d: Data?, _ step: String) -> ([String], Data)? {
            guard let d, d.count >= 6 else { return nil }
            if let (inner, plain) = unpacked(d, room) { return ([step, inner], plain) }
            if isPlausible(d) { return ([step], d) }
            return rawInflated(d, room).map { ([step, "deflate"], $0) }
        }
        if let h = open(hex(run), "hex") { return h }
        if let b = open(base64(run), "base64") { return b }
        // Behind a path: /files/eyJ…
        for i in run.indices.filter({ run[$0] == 0x2F }).prefix(8) where run.endIndex - i > 16 {
            if let b = open(base64(run[(i + 1)...]), "base64") { return b }
        }
        return nil
    }

    // MARK: Decoding

    /// Not binary, whatever the character set, going by the beginning.
    private static func isReadable(_ d: Data) -> Bool { !d.prefix(4096).contains { $0 < 0x20 && ![9, 10, 12, 13, 27].contains($0) } }

    private static func isText(_ d: Data) -> Bool {
        guard !d.isEmpty else { return false }
        // Random bytes fail here at once, without a string made of them.
        var isASCII = true
        for b in d {
            if b < 0x20 && b != 9 && b != 10 && b != 13 || b == 0x7F { return false }
            if b >= 0x80 { isASCII = false }
        }
        if isASCII { return true }
        return String(data: d, encoding: .utf8)?.unicodeScalars.allSatisfy { !(0x80..<0xA0).contains($0.value) } ?? false
    }
    /// Text without control characters, or a file of a known kind: chance does not make these.
    private static func isPlausible(_ d: Data) -> Bool {
        if isText(d) { return true }
        // How the files that `detectType` knows begin.
        guard let first = d.first, d.count > 8, [0x25, 0x89, 0xFF, 0x47, 0x52, 0x37, 0xCF, 0xCA, 0xD0, 0x53, 0x50].contains(first) || d.dropFirst(4).starts(with: Array("ftyp".utf8)) else { return false }
        let type = FileInspector.detectType(d)
        return !type.hasPrefix("text/") && !["application/octet-stream", "application/json", "application/xml", "application/gzip"].contains(type)
    }

    private static func unpacked(_ d: Data, _ room: Room) -> (step: String, data: Data)? {
        guard d.count > 8, room.left > 0 else { return nil }
        let a = d[d.startIndex], b = d[d.startIndex + 1]
        let step: String
        if a == 0x1F, b == 0x8B { step = "gzip" } else if a == 0x78, (Int(a) << 8 | Int(b)) % 31 == 0 { step = "deflate" } else { return nil }
        let out = ContentCoding.decode(d, encoding: step, limit: min(mostUnpacked, room.left))
        room.left -= out.count
        return out.isEmpty || out == d ? nil : (step == "gzip" ? "gzip" : "zlib", out)
    }
    /// Without a header, as SAML has it: nothing says so but that text comes out.
    private static func rawInflated(_ d: Data, _ room: Room) -> Data? {
        // Shorter ones are mostly keys. Block type 3 does not exist.
        guard room.left > 0, (48...(1 << 16)).contains(d.count), let first = d.first, first & 6 != 6, !isText(d) else { return nil }
        let out = ContentCoding.decode(d, encoding: "deflate", limit: min(mostUnpacked, room.left))
        if out != d { room.left -= out.count }
        return out.count >= 16 && out != d && isText(out) ? out : nil
    }

    private static func hex(_ run: ArraySlice<UInt8>) -> Data? {
        let digits = run.starts(with: [0x30, 0x78]) ? run.dropFirst(2) : run
        guard digits.count >= 2, digits.count % 2 == 0 else { return nil }
        var out = Data(capacity: digits.count / 2), high: UInt8?
        for c in digits {
            guard let v = hexValue(c) else { return nil }
            if let h = high { out.append(h << 4 | v); high = nil } else { high = v }
        }
        return out
    }
    private static func hexValue(_ c: UInt8) -> UInt8? {
        switch c {
        case 0x30...0x39: return c - 0x30
        case 0x41...0x46: return c - 0x41 + 10
        case 0x61...0x66: return c - 0x61 + 10
        default: return nil
        }
    }

    /// The value of each base64 letter in both alphabets; 255 for anything else.
    private static let values: [UInt8] = {
        var t = [UInt8](repeating: 255, count: 256)
        for (i, c) in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8.enumerated() { t[Int(c)] = UInt8(i) }
        t[0x2D] = 62; t[0x5F] = 63
        return t
    }()
    private static func base64(_ run: ArraySlice<UInt8>) -> Data? {
        guard run.count >= 2 else { return nil }
        var out = Data(capacity: run.count * 3 / 4 + 3), bits: UInt32 = 0, count = 0
        values.withUnsafeBufferPointer { t in
            for c in run {
                bits = bits << 6 | UInt32(t[Int(c)])
                count += 6
                if count >= 8 { count -= 8; out.append(UInt8(truncatingIfNeeded: bits >> UInt32(count))) }
            }
        }
        return out
    }

    private struct Run {
        var start: Int, characters: [UInt8]
        /// Where the last of several lines begins; 0 when there is one.
        var last = 0
        /// All of it; and when the last line is shorter, also without that line, which may be only the next word of the text, and that line alone.
        var readings: [ArraySlice<UInt8>] { last == 0 || characters.count > 1 << 16 ? [characters[...]] : [characters[...], characters[..<last], characters[last...]] }
    }
    /// Every unbroken row of base64 letters, until `body` says true. Lines of an even length, as in mail and PEM, count as one row;
    /// so do letters written as `\/` in JSON.
    private static func runs(_ data: Data, atLeast least: Int, _ body: (Run) -> Bool) -> Bool {
        data.withUnsafeBytes { b in
            values.withUnsafeBufferPointer { t in
                var i = 0
                while i < b.count {
                    guard t[Int(b[i])] != 255 else { i += 1; continue }
                    var run = Run(start: i, characters: []), piece = i, line = 0, first = 0
                    scan: while true {
                        while i < b.count, t[Int(b[i])] != 255 { i += 1 }
                        run.characters.append(contentsOf: b[piece..<i])
                        line += i - piece
                        guard i < b.count else { break }
                        if b[i] == 0x5C, i + 1 < b.count, b[i + 1] == 0x2F { i += 1; piece = i; continue }
                        // The end of a line: real, or written as \n in JSON.
                        if first == 0 { first = line }
                        guard line >= 60, line == first else { break }
                        var j = i
                        if b[j] == 0x0D { j += 1 } else if b[j] == 0x5C, j + 3 < b.count, b[j + 1] == 0x72 { j += 2 }
                        if j < b.count, b[j] == 0x0A { j += 1 } else if j + 1 < b.count, b[j] == 0x5C, b[j + 1] == 0x6E { j += 2 } else { break }
                        guard j < b.count, t[Int(b[j])] != 255 else { break scan }
                        // A longer line is no part of the row.
                        var end = j, letters = 0
                        while end < b.count, letters <= first {
                            if t[Int(b[end])] != 255 { letters += 1 } else if b[end] != 0x5C || end + 1 >= b.count || b[end + 1] != 0x2F { break }
                            end += 1
                        }
                        guard letters <= first else { break scan }
                        run.last = run.characters.count
                        (i, piece, line) = (j, j, 0)
                    }
                    if run.characters.count >= least, body(run) { return true }
                }
                return false
            }
        }
    }

    /// With `%40`, `\u0040` and `\/` written out; nil when there is nothing of the kind.
    static func unescaped(_ data: Data) -> Data? {
        guard data.contains(0x25) || data.contains(0x5C) else { return nil }
        var out = Data(capacity: data.count), changed = false
        data.withUnsafeBytes { b in
            func number(_ from: Int, _ count: Int) -> UInt32? {
                guard from + count <= b.count else { return nil }
                var n: UInt32 = 0
                for k in from..<(from + count) { guard let v = hexValue(b[k]) else { return nil }; n = n << 4 | UInt32(v) }
                return n
            }
            var i = 0
            while i < b.count {
                if b[i] == 0x25, let n = number(i + 1, 2) { out.append(UInt8(n)); i += 3; changed = true; continue }
                if b[i] == 0x5C, i + 1 < b.count {
                    if b[i + 1] == 0x75, var n = number(i + 2, 4) {
                        i += 6
                        if (0xD800..<0xDC00).contains(n), i + 1 < b.count, b[i] == 0x5C, b[i + 1] == 0x75, let low = number(i + 2, 4), (0xDC00..<0xE000).contains(low) {
                            n = 0x10000 + (n - 0xD800) << 10 + (low - 0xDC00)
                            i += 6
                        }
                        out.append(contentsOf: String(Unicode.Scalar(n).map(Character.init) ?? "\u{FFFD}").utf8)
                        changed = true
                        continue
                    }
                    if [0x2F, 0x22, 0x5C].contains(b[i + 1]) { out.append(b[i + 1]); i += 2; changed = true; continue }
                }
                out.append(b[i])
                i += 1
            }
        }
        return changed ? out : nil
    }
}
