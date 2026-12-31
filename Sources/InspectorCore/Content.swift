import Compression
import CryptoKit
import Foundation
import UniformTypeIdentifiers
import zlib

// MARK: Content-Encoding

public enum ContentCoding {
    /// The body as the application sees it. Unknown or broken encodings give the bytes as they are.
    public static func decode(_ data: Data, encoding: String?, limit: Int = 256 * 1024 * 1024) -> Data {
        var out = data
        let codings = (encoding ?? "").lowercased().split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        for coding in codings.reversed() where !coding.isEmpty && coding != "identity" {
            guard let next = decodeOne(out, coding, limit: limit) else { return out }
            out = next
        }
        return out
    }

    public static func canDecode(_ encoding: String?) -> Bool {
        (encoding ?? "").lowercased().split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            .allSatisfy { ["", "identity", "gzip", "x-gzip", "deflate", "br"].contains($0) }
    }

    private static func decodeOne(_ data: Data, _ coding: String, limit: Int) -> Data? {
        switch coding {
        case "gzip", "x-gzip":
            return gunzip(data, limit: limit)
        case "deflate":
            // Usually zlib-wrapped, sometimes raw.
            if data.count > 2, data.first! & 0x0F == 8,
               (Int(data[data.startIndex]) << 8 | Int(data[data.startIndex + 1])) % 31 == 0 {
                return inflate(data.dropFirst(2), COMPRESSION_ZLIB, limit: limit)
            }
            return inflate(data, COMPRESSION_ZLIB, limit: limit)
        case "br":
            return inflate(data, COMPRESSION_BROTLI, limit: limit)
        default:
            return nil
        }
    }

    /// A body may be several compressed pieces one after another. With zlib, since the system's decoder does not tell where a piece ends.
    /// Keeps what it got when the input is cut short, and does not mind a wrong checksum.
    private static func gunzip(_ data: Data, limit: Int) -> Data? {
        guard var start = gzipHeaderLength(data) else { return nil }
        let bytes = Data(data)
        var out = Data(), buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            var stream = z_stream()
            guard inflateInit2_(&stream, -15, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else { return nil }
            defer { inflateEnd(&stream) }
            var status = Z_OK
            let left = bytes.withUnsafeBytes { raw -> Int in
                stream.next_in = UnsafeMutablePointer(mutating: raw.bindMemory(to: UInt8.self).baseAddress! + start)
                stream.avail_in = UInt32(clamping: bytes.count - start)
                while status == Z_OK, out.count < limit {
                    let made = buffer.withUnsafeMutableBufferPointer { b -> Int in
                        stream.next_out = b.baseAddress
                        stream.avail_out = UInt32(b.count)
                        status = zlib.inflate(&stream, Z_NO_FLUSH)
                        return b.count - Int(stream.avail_out)
                    }
                    out.append(contentsOf: buffer[0..<made])
                }
                return Int(stream.avail_in)
            }
            guard status == Z_STREAM_END else { return out.isEmpty ? nil : out }
            // Checksum and length come after each piece.
            let next = bytes.count - left + 8
            guard next < bytes.count, out.count < limit, let head = gzipHeaderLength(bytes, from: next) else { return out }
            start = next + head
        }
    }

    /// Copies nothing: a body may have very many pieces.
    private static func gzipHeaderLength(_ data: Data, from start: Int = 0) -> Int? {
        let first = data.startIndex + start, count = min(data.count - start, 64 * 1024)
        func d(_ i: Int) -> UInt8 { data[first + i] }
        guard count > 18, d(0) == 0x1F, d(1) == 0x8B, d(2) == 8 else { return nil }
        let flags = d(3)
        var i = 10
        if flags & 4 != 0 { i += 2 + Int(d(10)) + Int(d(11)) << 8 }
        for bit in [UInt8(8), 16] where flags & bit != 0 {
            while i < count, d(i) != 0 { i += 1 }
            i += 1
        }
        if flags & 2 != 0 { i += 2 }
        return i < count ? i : nil
    }

    /// Streaming inflate that keeps what it got when the input is cut short.
    static func inflate(_ input: Data, _ algorithm: compression_algorithm, limit: Int) -> Data? {
        guard !input.isEmpty else { return Data() }
        let stream = UnsafeMutablePointer<compression_stream>.allocate(capacity: 1)
        defer { stream.deallocate() }
        guard compression_stream_init(stream, COMPRESSION_STREAM_DECODE, algorithm) == COMPRESSION_STATUS_OK else { return nil }
        defer { compression_stream_destroy(stream) }
        let chunk = 64 * 1024
        let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: chunk)
        defer { buffer.deallocate() }
        var out = Data()
        let bytes = Data(input)
        return bytes.withUnsafeBytes { raw -> Data? in
            stream.pointee.src_ptr = raw.bindMemory(to: UInt8.self).baseAddress!
            stream.pointee.src_size = bytes.count
            while true {
                stream.pointee.dst_ptr = buffer
                stream.pointee.dst_size = chunk
                let status = compression_stream_process(stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                let produced = chunk - stream.pointee.dst_size
                out.append(buffer, count: produced)
                if status == COMPRESSION_STATUS_END || out.count >= limit { return out }
                if status != COMPRESSION_STATUS_OK || produced == 0 { return out.isEmpty ? nil : out }
            }
        }
    }

    public static func deflateRaw(_ input: Data) -> Data {
        guard !input.isEmpty else { return Data() }
        let capacity = input.count + 1024
        var out = Data(count: capacity)
        let n = out.withUnsafeMutableBytes { dst in
            input.withUnsafeBytes { src in
                compression_encode_buffer(dst.bindMemory(to: UInt8.self).baseAddress!, capacity,
                                          src.bindMemory(to: UInt8.self).baseAddress!, input.count, nil, COMPRESSION_ZLIB)
            }
        }
        return out.prefix(n)
    }
}

// MARK: Text

public enum TextDecoding {
    /// Text to read: JSON and XML indented. Nil when it is not text.
    public static func pretty(_ d: Data, contentType: String? = nil) -> String? {
        if let object = JSONValue.objects(d, .fragmentsAllowed), !(object is String) {
            if let out = JSONPath.pretty(d) { return out }
            // In another encoding than UTF-8.
            if let out = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes, .fragmentsAllowed]) {
                return String(decoding: out, as: UTF8.self)
            }
        }
        if contentType?.lowercased().contains("html") != true, let xml = XML.pretty(d) { return xml }
        return string(d, contentType: contentType) ?? string(uncut(d), contentType: contentType)
    }

    /// Less a character of UTF-8 of which only the first bytes came: a body cut short is still text.
    private static func uncut(_ d: Data) -> Data {
        // In a few bytes it is more likely that they are no text.
        guard d.count > 16, let i = d.suffix(3).lastIndex(where: { $0 >= 0xC0 }) else { return d }
        return d.endIndex - i < (d[i] >= 0xF0 ? 4 : d[i] >= 0xE0 ? 3 : 2) ? d[..<i] : d
    }

    /// Whether the first `limit` bytes are text, wherever they are cut.
    public static func isText(_ data: Data, contentType: String?, limit: Int) -> Bool {
        let start = data.prefix(limit)
        return string(start, contentType: contentType) != nil || string(uncut(start), contentType: contentType) != nil
    }

    /// The first `limit` bytes, less a character of UTF-8 that would be cut in two: the rest would then not pass for text.
    static func start(of data: Data, _ limit: Int) -> Data {
        guard data.count > limit else { return data }
        var d = data.prefix(limit)
        for _ in 0..<3 { if let last = d.last, last & 0xC0 == 0x80 { d.removeLast() } }
        if let last = d.last, last >= 0xC0 { d.removeLast() }
        return d
    }

    public static func string(_ data: Data, contentType: String? = nil) -> String? {
        if let encoding = encoding(contentType), let s = String(data: data, encoding: encoding) { return s }
        if let s = String(data: data, encoding: .utf8) { return looksLikeText(s) ? s : nil }
        return nil
    }

    /// The one the charset names, if it is known.
    private static func encoding(_ contentType: String?) -> String.Encoding? {
        guard let charset = parameter("charset", in: contentType) else { return nil }
        let cf = CFStringConvertIANACharSetNameToEncoding(charset as CFString)
        return cf == kCFStringEncodingInvalidId ? nil : .init(rawValue: CFStringConvertEncodingToNSStringEncoding(cf))
    }

    /// A body to be changed as text, in UTF-8. One that is UTF-8 already stays, whatever its header says: programs that read JSON do not look at that.
    public static func utf8(_ body: Data, _ headers: [Header]) -> Data {
        // UTF-16 without a byte order mark passes for UTF-8 with zeros.
        guard body.contains(0) || String(data: body, encoding: .utf8) == nil, let encoding = encoding(headers.first("Content-Type")),
              let text = String(data: body, encoding: encoding) else { return body }
        return Data(text.utf8)
    }
    /// Puts in a body written as UTF-8. A charset that would make another text of it is corrected.
    public static func replace(_ body: inout Data, _ headers: inout [Header], with new: Data) {
        body = new
        guard let type = headers.first("Content-Type"), let encoding = encoding(type), let text = String(data: new, encoding: .utf8), String(data: new, encoding: encoding) != text else { return }
        headers.set("Content-Type", type.replacingOccurrences(of: #"(;\s*charset\s*=\s*)("[^"]*"|[^;\s]*)"#, with: "$1utf-8", options: [.regularExpression, .caseInsensitive]))
    }

    private static func looksLikeText(_ s: String) -> Bool {
        !s.unicodeScalars.prefix(4096).contains { $0.value < 32 && ![9, 10, 12, 13, 27].contains($0.value) }
    }

    /// `name="value"` of a header like Content-Type or Content-Disposition.
    public static func parameter(_ name: String, in header: String?) -> String? {
        guard let header else { return nil }
        var parts: [String] = [], current = "", quoted = false, escaped = false
        for c in header {
            if c == "\"", !escaped { quoted.toggle() }
            escaped = quoted && !escaped && c == "\\"
            if c == ";", !quoted { parts.append(current); current = "" } else { current.append(c) }
        }
        parts.append(current)
        var plain: String?, pieces: [Int: (value: String, encoded: Bool)] = [:]
        for part in parts.dropFirst() {
            let pair = part.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard pair.count == 2 else { continue }
            let key = pair[0].lowercased()
            var value = pair[1].trimmingCharacters(in: CharacterSet(charactersIn: "\""))
            if pair[1].contains("\\\""), pair[1].count > 1, pair[1].first == "\"", pair[1].last == "\"" {
                value = pair[1].dropFirst().dropLast().replacingOccurrences(of: #"\\(["\\])"#, with: "$1", options: .regularExpression)
            }
            if key == name { plain = plain ?? value; continue }
            // `name*`, or a long value in pieces: `name*0`, `name*1*` and so on. A star at the end: percent-encoded.
            guard key.hasPrefix(name + "*") else { continue }
            let rest = key.dropFirst(name.count + 1), encoded = rest.isEmpty || rest.hasSuffix("*")
            if let n = rest.isEmpty ? 0 : Int(encoded ? rest.dropLast() : rest), pieces[n] == nil { pieces[n] = (value, encoded) }
        }
        // It says more than the plain one, which is there for old programs.
        guard let first = pieces[0] else { return plain }
        var charset = "utf-8", bytes = Data(), n = 0
        while let (written, encoded) = pieces[n] {
            var value = written
            if n == 0, first.encoded {
                let named = value.split(separator: "'", maxSplits: 2, omittingEmptySubsequences: false)
                if named.count == 3 { charset = String(named[0]); value = String(named[2]) }
            }
            bytes += encoded ? percentDecoded(value) : Data(value.utf8)
            n += 1
        }
        return string(bytes, contentType: "text/plain; charset=\(charset)") ?? plain ?? String(decoding: bytes, as: UTF8.self)
    }

    private static func percentDecoded(_ text: String) -> Data {
        let b = [UInt8](text.utf8)
        var out = Data(), i = 0
        while i < b.count {
            if b[i] == 0x25, i + 2 < b.count, b[i + 1] != 0x2B, b[i + 1] != 0x2D, let byte = UInt8(String(decoding: b[(i + 1)...(i + 2)], as: UTF8.self), radix: 16) { out.append(byte); i += 3 }
            else { out.append(b[i]); i += 1 }
        }
        return out
    }
}

// MARK: Forms and MIME

public enum FormData {
    public static func urlEncoded(_ text: String) -> [Header] {
        guard !text.isEmpty else { return [] }
        return text.split(separator: "&").map { pair in
            let kv = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map {
                $0.replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? String($0)
            }
            return Header(kv[0], kv.count > 1 ? kv[1] : "")
        }
    }
}

/// A MIME part: a mail message, one of its parts, or a part of a multipart body.
public struct MIMEPart: Sendable {
    public var headers: [Header]
    /// Transfer-decoded.
    public var body: Data
    public var children: [MIMEPart]

    public var contentType: String { headers.first("Content-Type") ?? "text/plain" }
    public var fileName: String? {
        (TextDecoding.parameter("filename", in: headers.first("Content-Disposition"))
            ?? TextDecoding.parameter("name", in: headers.first("Content-Type"))).map(MIME.decodeWords)
    }
    public var fieldName: String? { TextDecoding.parameter("name", in: headers.first("Content-Disposition")) }
    public var isAttachment: Bool {
        fileName != nil || (headers.first("Content-Disposition")?.lowercased().hasPrefix("attachment") ?? false)
    }
    /// This part's leaves, itself included when it has no children.
    public var leaves: [MIMEPart] { children.isEmpty ? [self] : children.flatMap(\.leaves) }
}

public enum MIME {
    public static func parse(_ data: Data, depth: Int = 0) -> MIMEPart {
        let (headers, body) = splitHead(data)
        return part(headers: headers, rawBody: body, depth: depth)
    }

    /// The parts of a multipart body whose headers came separately (HTTP).
    public static func multipart(_ body: Data, contentType: String?) -> [MIMEPart] {
        guard let contentType, contentType.lowercased().hasPrefix("multipart/"),
              let boundary = TextDecoding.parameter("boundary", in: contentType) else { return [] }
        return split(body, boundary: boundary).map { parse($0, depth: 1) }
    }

    private static func part(headers: [Header], rawBody: Data, depth: Int) -> MIMEPart {
        let type = headers.first("Content-Type")
        if depth < 12, type?.lowercased().hasPrefix("multipart/") == true, let b = TextDecoding.parameter("boundary", in: type) {
            return MIMEPart(headers: headers, body: rawBody, children: split(rawBody, boundary: b).map { parse($0, depth: depth + 1) })
        }
        let body: Data
        switch headers.first("Content-Transfer-Encoding")?.lowercased().trimmingCharacters(in: .whitespaces) {
        case "base64": body = base64(rawBody) ?? rawBody
        case "quoted-printable": body = quotedPrintable(rawBody)
        default: body = rawBody
        }
        if depth < 12, type?.lowercased().hasPrefix("message/rfc822") == true {
            return MIMEPart(headers: headers, body: body, children: [parse(body, depth: depth + 1)])
        }
        return MIMEPart(headers: headers, body: body, children: [])
    }

    /// Also without the padding at the end, or cut short.
    private static func base64(_ d: Data) -> Data? {
        if let whole = Data(base64Encoded: d, options: .ignoreUnknownCharacters) { return whole }
        var b = d.filter { ![0x20, 0x09, 0x0D, 0x0A].contains($0) }
        if b.count % 4 == 1 { b.removeLast() }
        // Fails when anything else is in it.
        return Data(base64Encoded: b + Data(repeating: 0x3D, count: (4 - b.count % 4) % 4))
    }

    public static func splitHead(_ data: Data) -> (headers: [Header], body: Data) {
        let data = Data(data)
        var end = data.endIndex, bodyStart = data.endIndex
        if data.starts(with: Data("\r\n".utf8)) { return ([], Data(data.dropFirst(2))) }
        if data.first == 0x0A { return ([], Data(data.dropFirst())) }
        if let r = data.range(of: Data("\r\n\r\n".utf8)) { end = r.lowerBound; bodyStart = r.upperBound }
        // The first empty line counts: the body may have the other kind of line ends.
        if let r = data.range(of: Data("\n\n".utf8), in: data.startIndex..<end) { end = r.lowerBound; bodyStart = r.upperBound }
        let text = String(decoding: data[data.startIndex..<end], as: UTF8.self).replacingOccurrences(of: "\r\n", with: "\n")
        return (headerFields(text), Data(data[bodyStart...]))
    }

    public static func headerFields(_ text: String) -> [Header] {
        var headers: [Header] = []
        for line in text.split(whereSeparator: { $0 == "\n" || $0 == "\r\n" }) {
            if line.first == " " || line.first == "\t", !headers.isEmpty {
                headers[headers.count - 1].value += " " + line.trimmingCharacters(in: .whitespaces)
            } else if let colon = line.firstIndex(of: ":") {
                headers.append(Header(String(line[..<colon]), line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)))
            }
        }
        return headers
    }

    private static func split(_ body: Data, boundary: String) -> [Data] {
        let marker = Data("--\(boundary)".utf8)
        var parts: [Data] = []
        var start: Data.Index?
        var from = body.startIndex
        while let r = body.range(of: marker, in: from..<body.endIndex) {
            // A boundary starts a line.
            guard r.lowerBound == body.startIndex || body[r.lowerBound - 1] == 0x0A else { from = r.upperBound; continue }
            // And ends it, or it is a longer one that begins the same way.
            let after = body[r.upperBound...]
            guard after.first.map({ [0x20, 0x09, 0x0D, 0x0A].contains($0) }) ?? true || after.starts(with: Data("--".utf8)) else { from = r.upperBound; continue }
            if let start {
                var end = r.lowerBound
                if end > start, body[end - 1] == 0x0A { end -= 1 }
                if end > start, body[end - 1] == 0x0D { end -= 1 }
                parts.append(Data(body[start..<max(start, end)]))
            }
            if body[r.upperBound...].starts(with: Data("--".utf8)) { return parts }
            guard let newline = body[r.upperBound...].firstIndex(of: 0x0A) else { return parts }
            start = newline + 1
            from = newline + 1
        }
        if let start, start < body.endIndex { parts.append(Data(body[start...])) }  // cut short
        return parts
    }

    static func quotedPrintable(_ data: Data) -> Data {
        var out = Data(capacity: data.count)
        let b = [UInt8](data)
        var i = 0
        while i < b.count {
            guard b[i] == 0x3D else { out.append(b[i]); i += 1; continue }
            if i + 1 < b.count, b[i + 1] == 0x0A { i += 2; continue }
            if i + 2 < b.count, b[i + 1] == 0x0D { i += 3; continue }
            // A sign is a number to `UInt8`, but not here.
            if i + 2 < b.count, b[i + 1] != 0x2B, b[i + 1] != 0x2D, let byte = UInt8(String(decoding: b[(i + 1)...(i + 2)], as: UTF8.self), radix: 16) {
                out.append(byte); i += 3
            } else { out.append(b[i]); i += 1 }
        }
        return out
    }

    /// RFC 2047 encoded words: `=?utf-8?B?...?=`.
    public static func decodeWords(_ text: String) -> String {
        guard text.contains("=?") else { return text }
        let regex = try! NSRegularExpression(pattern: #"=\?([^?]+)\?([bBqQ])\?([^?]*)\?="#)
        let joined = text.replacingOccurrences(of: #"\?=\s+=\?"#, with: "?==?", options: .regularExpression)
        var out = "", last = joined.startIndex, words: [(charset: String, payload: String, bytes: Data?)] = []
        // Some programs cut a character in two between words, so those side by side are read together.
        func flush() {
            guard let charset = words.first?.charset else { return }
            func read(_ d: Data) -> String? { TextDecoding.string(d, contentType: "text/plain; charset=\(charset)") }
            let bytes = words.compactMap(\.bytes)
            out += (bytes.count == words.count ? read(Data(bytes.joined())) : nil) ?? words.map { $0.bytes.flatMap(read) ?? $0.payload }.joined()
            words = []
        }
        for m in regex.matches(in: joined, range: NSRange(joined.startIndex..., in: joined)) {
            let whole = Range(m.range, in: joined)!
            let charset = joined[Range(m.range(at: 1), in: joined)!].lowercased()
            if whole.lowerBound != last || words.first?.charset != charset { flush() }
            out += joined[last..<whole.lowerBound]
            let payload = String(joined[Range(m.range(at: 3), in: joined)!])
            let isB = joined[Range(m.range(at: 2), in: joined)!].lowercased() == "b"
            let bytes = isB ? base64(Data(payload.utf8))
                            : quotedPrintable(Data(payload.replacingOccurrences(of: "_", with: " ").utf8))
            words.append((charset, payload, bytes))
            last = whole.upperBound
        }
        flush()
        return out + joined[last...]
    }

    public static func summary(_ message: Data, account: String? = nil, from: String? = nil, to: [String]? = nil) -> MailSummary {
        let headers = splitHead(message).headers
        func addresses(_ name: String) -> [String] {
            headers.all(name).flatMap(list).map(address).filter { !$0.isEmpty }
        }
        return MailSummary(account: account, from: from ?? addresses("From").first ?? "",
                           to: to ?? (addresses("To") + addresses("Cc")),
                           subject: decodeWords(headers.first("Subject") ?? ""))
    }

    /// Splits a list of addresses. A comma in a quoted name or in angle brackets belongs to the address: `"Doe, Jane" <jane@example.com>`.
    private static func list(_ text: String) -> [String] {
        var out = [""], quoted = false, inAngle = false, escaped = false
        for c in text {
            if c == ",", !quoted, !inAngle { out.append(""); continue }
            out[out.count - 1].append(c)
            if escaped { escaped = false; continue }
            if c == "\\", quoted { escaped = true } else if c == "\"" { quoted.toggle() }
            else if c == "<", !quoted { inAngle = true } else if c == ">", !quoted { inAngle = false }
        }
        return out
    }

    public static func address(_ text: String) -> String {
        if let open = text.lastIndex(of: "<"), let close = text.lastIndex(of: ">"), open < close {
            return String(text[text.index(after: open)..<close])
        }
        return text.trimmingCharacters(in: .whitespaces)
    }
}

// MARK: Files

public enum FileInspector {
    /// What a file is sent as. The name decides only where the bytes say little: style sheets, scripts and SVG all look like text.
    public static func type(of data: Data, at path: String) -> String {
        let found = detectType(data), ext = (path as NSString).pathExtension.lowercased()
        // A bracket at the start is not yet JSON: `[hidden] { display: none }`.
        let isUnsure = ["text/plain", "application/octet-stream", "application/xml", "text/xml"].contains(found)
            || found == "application/json" && JSONValue.objects(data) == nil
        guard isUnsure, !ext.isEmpty, ext != "bin",
              let named = UTType(filenameExtension: ext)?.preferredMIMEType else { return found }
        return named
    }

    /// The real type, from the first bytes.
    public static func detectType(_ d: Data) -> String {
        let b = [UInt8](d.prefix(16))
        func has(_ prefix: [UInt8], at offset: Int = 0) -> Bool {
            b.count >= offset + prefix.count && Array(b[offset..<offset + prefix.count]) == prefix
        }
        if has([0x25, 0x50, 0x44, 0x46]) { return "application/pdf" }
        if has([0x89, 0x50, 0x4E, 0x47]) { return "image/png" }
        if has([0xFF, 0xD8, 0xFF]) { return "image/jpeg" }
        if has(Array("GIF8".utf8)) { return "image/gif" }
        if has(Array("RIFF".utf8)), has(Array("WEBP".utf8), at: 8) { return "image/webp" }
        if has(Array("ftyp".utf8), at: 4) { return has(Array("hei".utf8), at: 8) ? "image/heic" : "video/mp4" }
        if has([0x1F, 0x8B]) { return "application/gzip" }
        if has(Array("7z".utf8) + [0xBC, 0xAF]) { return "application/x-7z-compressed" }
        if has([0x52, 0x61, 0x72, 0x21]) { return "application/vnd.rar" }
        if has([0xCF, 0xFA, 0xED, 0xFE]) || has([0xCA, 0xFE, 0xBA, 0xBE]) { return "application/x-mach-binary" }
        if has([0xD0, 0xCF, 0x11, 0xE0]) { return "application/x-ole-storage" }
        if has(Array("SQLite format".utf8)) { return "application/vnd.sqlite3" }
        if has([0x50, 0x4B, 0x03, 0x04]) {
            let names = ZipReader.entries(d).map(\.name)
            if names.contains(where: { $0.hasPrefix("word/") }) { return "application/vnd.openxmlformats-officedocument.wordprocessingml.document" }
            if names.contains(where: { $0.hasPrefix("xl/") }) { return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" }
            if names.contains(where: { $0.hasPrefix("ppt/") }) { return "application/vnd.openxmlformats-officedocument.presentationml.presentation" }
            return "application/zip"
        }
        if let text = TextDecoding.string(d.prefix(4096).count == d.count ? d : trimToCharacter(d.prefix(4096))) {
            let t = text.drop { $0.isWhitespace }
            if t.hasPrefix("{") || t.hasPrefix("[") { return "application/json" }
            if t.hasPrefix("<?xml") { return "application/xml" }
            if t.lowercased().hasPrefix("<!doctype html") || t.lowercased().hasPrefix("<html") { return "text/html" }
            return "text/plain"
        }
        return "application/octet-stream"
    }

    private static func trimToCharacter(_ d: Data) -> Data {
        var d = Data(d)
        for _ in 0..<4 where String(data: d, encoding: .utf8) == nil { d.removeLast() }
        return d
    }

    public static func describe(_ data: Data, name: String, declaredType: String?, side: Side, index: Int) -> FileInfo {
        let type = detectType(data)
        return FileInfo(side: side, index: index, name: name, declaredType: declaredType, detectedType: type, size: data.count,
                        sha256: SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined(),
                        contents: type == "application/zip" ? ZipReader.entries(data).prefix(200).map(\.name) : nil)
    }

    public struct Found: Sendable { public var info: FileInfo; public var data: Data }

    /// Files in one side of an exchange. `body` is content-decoded.
    public static func files(in exchange: Exchange, side: Side, body: Data) -> [Found] {
        guard !body.isEmpty else { return [] }
        let message = exchange.message(side)
        var parts: [(name: String, type: String?, data: Data)] = []
        if exchange.proto.isMail {
            for leaf in MIME.parse(body).leaves where leaf.isAttachment {
                parts.append((leaf.fileName ?? "attachment", leaf.headers.first("Content-Type"), leaf.body))
            }
        } else if message.contentType?.lowercased().hasPrefix("multipart/") == true {
            for leaf in MIME.multipart(body, contentType: message.contentType).flatMap(\.leaves) where leaf.fileName != nil {
                parts.append((leaf.fileName!, leaf.headers.first("Content-Type"), leaf.body))
            }
        } else if let name = singleFileName(exchange, side: side, body: body) {
            parts.append((name, message.contentType, body))
        }
        return parts.enumerated().map { i, p in
            Found(info: describe(p.data, name: p.name, declaredType: p.type, side: side, index: i), data: p.data)
        }
    }

    /// A body that is itself a file: named by Content-Disposition, or of a type that is not page data.
    private static func singleFileName(_ exchange: Exchange, side: Side, body: Data) -> String? {
        let message = exchange.message(side)
        let disposition = message.headers.first("Content-Disposition")
        if let name = TextDecoding.parameter("filename", in: disposition) { return MIME.decodeWords(name) }
        let last = exchange.path.split(separator: "/").last.map { String($0).removingPercentEncoding ?? String($0) } ?? ""
        let type = detectType(body)
        let data = ["application/json", "text/html", "text/plain", "application/xml", "application/octet-stream"]
        if disposition?.lowercased().hasPrefix("attachment") == true { return last.isEmpty ? "download" : last }
        guard !data.contains(type) else { return nil }
        return last.isEmpty ? "body" : last
    }

    /// Searchable text of a file: Office documents and plain text. PDF text comes from `pdfText`, set by the app
    /// layer, which has PDFKit.
    public static func text(_ data: Data, type: String? = nil) -> String? {
        let type = type ?? detectType(data)
        if type == "application/pdf" { return pdfText?(data) }
        if type.contains("openxmlformats") {
            let wanted = ZipReader.entries(data).filter {
                $0.name == "word/document.xml" || $0.name == "xl/sharedStrings.xml" || $0.name.hasPrefix("ppt/slides/slide")
            }
            // For all parts together: a small file can hold thousands that unpack to gigabytes.
            var left = 16 * 1024 * 1024, texts: [String] = []
            for part in wanted.prefix(2000) where left > 0 {
                guard let text = ZipReader.read(part, from: data, limit: left)?.prefix(left) else { continue }
                left -= text.count
                texts.append(String(decoding: text, as: UTF8.self))
            }
            let xml = texts.joined(separator: "\n")
            let plain = xml.replacingOccurrences(of: #"</(w:p|si|a:p)>"#, with: "\n", options: .regularExpression)
                .replacingOccurrences(of: #"<(w:tab|w:br|a:br)\s*/>"#, with: " ", options: .regularExpression)
                .replacingOccurrences(of: "<[^>]+>", with: "", options: .regularExpression)
            // "&" last, or "&amp;lt;" would become "<".
            return [("&lt;", "<"), ("&gt;", ">"), ("&quot;", "\""), ("&apos;", "'"), ("&amp;", "&")].reduce(plain) { $0.replacingOccurrences(of: $1.0, with: $1.1) }
        }
        return TextDecoding.string(data)
    }

    /// Text of a file, or of the files in a ZIP; those in it that are archives themselves stay closed.
    static func texts(_ data: Data, type: String) -> [String] {
        type == "application/zip" ? unzipped(data).compactMap { d in let t = detectType(d); return t == "application/zip" ? nil : text(d, type: t) } : text(data, type: type).map { [$0] } ?? []
    }
    /// The files in a ZIP, 16 MB of them in all: a small one can hold gigabytes. Those with a password give nothing readable.
    static func unzipped(_ data: Data) -> [Data] {
        var left = 16 << 20, out: [Data] = []
        for entry in ZipReader.entries(data).prefix(2000) where left > 0 && entry.size > 0 {
            guard let d = ZipReader.read(entry, from: data, limit: left)?.prefix(left) else { continue }
            left -= d.count
            out.append(Data(d))
        }
        return out
    }

    public static var pdfText: (@Sendable (Data) -> String?)? {
        get { pdfReader.value }
        set { pdfReader.value = newValue }
    }
    private static let pdfReader = Guarded<(@Sendable (Data) -> String?)?>(nil)
}

/// Reads ZIP central directories and entries; enough for archive listings and Office documents.
public enum ZipReader {
    public struct Entry: Sendable { public var name: String; var method: Int; var compressed: Int; public var size: Int; var offset: Int }

    public static func entries(_ data: Data) -> [Entry] {
        let d = Data(data)
        func u16(_ i: Int) -> Int { i + 1 < d.count ? Int(d[i]) | Int(d[i + 1]) << 8 : 0 }
        func u32(_ i: Int) -> Int { u16(i) | u16(i + 2) << 16 }
        guard let end = d.range(of: Data([0x50, 0x4B, 5, 6]), options: .backwards)?.lowerBound else { return [] }
        var i = u32(end + 16), out: [Entry] = []
        for _ in 0..<u16(end + 10) {
            guard i >= 0, i + 46 <= d.count, u32(i) == 0x02014B50 else { break }
            let nameLength = u16(i + 28)
            guard i + 46 + nameLength <= d.count else { break }
            out.append(Entry(name: String(decoding: d[(i + 46)..<(i + 46 + nameLength)], as: UTF8.self), method: u16(i + 10),
                             compressed: u32(i + 20), size: u32(i + 24), offset: u32(i + 42)))
            i += 46 + nameLength + u16(i + 30) + u16(i + 32)
        }
        return out
    }

    public static func read(_ e: Entry, from data: Data, limit: Int = 64 * 1024 * 1024) -> Data? {
        let d = Data(data)
        guard e.offset + 30 <= d.count else { return nil }
        let start = e.offset + 30 + Int(d[e.offset + 26]) + Int(d[e.offset + 27]) << 8 + Int(d[e.offset + 28]) + Int(d[e.offset + 29]) << 8
        guard start + e.compressed <= d.count else { return nil }
        let raw = d[start..<(start + e.compressed)]
        return e.method == 0 ? Data(raw) : ContentCoding.inflate(raw, COMPRESSION_ZLIB, limit: limit)
    }
}
