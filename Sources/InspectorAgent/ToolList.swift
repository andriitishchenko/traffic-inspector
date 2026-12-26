import Foundation
import InspectorCore

/// A tool as agents see it.
public struct AgentTool: Sendable {
    public enum Effect: Sendable { case reads, changes, destroys }
    public var name: String
    public var about: String
    public var effect: Effect
    /// Property name → JSON schema.
    var properties: [(String, JSONValue)]
    var required: [String]

    /// One line for people: `id* side format`; a star marks what is required.
    public var arguments: String { properties.map { $0.0 + (required.contains($0.0) ? "*" : "") }.joined(separator: " ") }

    public var schema: JSONValue {
        ["type": "object", "properties": .object(Dictionary(properties) { $1 }), "required": .array(required.map { .string($0) }), "additionalProperties": false]
    }
    public var json: JSONValue {
        ["name": .string(name), "description": .string(about), "inputSchema": schema,
         "annotations": ["readOnlyHint": .bool(effect == .reads), "destructiveHint": .bool(effect == .destroys), "openWorldHint": .bool(name == "send_request")]]
    }
}

private func text(_ about: String, _ values: [String] = []) -> JSONValue {
    var o: [String: JSONValue] = ["type": "string", "description": .string(about)]
    if !values.isEmpty { o["enum"] = .array(values.map { .string($0) }) }
    return .object(o)
}
private func number(_ about: String) -> JSONValue { ["type": "integer", "description": .string(about)] }
private func flag(_ about: String) -> JSONValue { ["type": "boolean", "description": .string(about)] }
private func list(_ about: String, of item: JSONValue = ["type": "string"]) -> JSONValue { ["type": "array", "items": item, "description": .string(about)] }
private func object(_ about: String) -> JSONValue { ["type": "object", "description": .string(about)] }
private let session = ("session", text("A saved session from the sessions tool (name or path). Leave out for the current one."))
private let filter = ("filter", ["description": "Filter text, for example \"host:example.com status:5xx\"; or an object for nested conditions. See the guide tool."] as JSONValue)
private let noise = ("hide_noise", flag("Leave out what the profile calls noise: analytics, ads, pictures, system checks. hidden_as_noise counts it. Default false"))
private let module = ("module", text("From list_modules", ["serial", "wifi", "bluetooth"]))
private let recordFilter = ("filter", text("Words, or name:value with kind, source, title, direction, size and the record's fields; - negates, :> and :< compare numbers. Example: kind:network signal:>-60"))
private let headers = object("Header names and values")

extension AgentTool {
    private init(_ name: String, _ effect: Effect, _ about: String, _ properties: [(String, JSONValue)] = [], required: [String] = []) {
        self.init(name: name, about: about, effect: effect, properties: properties, required: required)
    }

    public static func named(_ name: String) -> AgentTool? { all.first { $0.name == name } }

    public static let all: [AgentTool] = [
        // Start here
        AgentTool("guide", .reads, "How to use Traffic Inspector: the usual order of steps, the filter language, rule actions, what to do when an app shows no traffic. Read it once before the first use."),
        AgentTool("status", .reads, "What is going on: capturing or not, which way, which apps, whether the certificate is trusted, held messages, and what is still missing (`to_do`)."),

        // Capture
        AgentTool("capture", .changes, "Starts or stops capturing. all_off also switches off rules, breakpoints and packet loss, and gives the Mac its direct network back.",
                  [("action", text("What to do", ["start", "stop", "all_off", "pause_recording", "resume_recording"])),
                   ("way", text("How this Mac's traffic gets here: transparent (system extension: every connection, also mail), systemProxy (changes the Mac's proxy setting until stop; web traffic, and mail and other protocols of apps that also use its SOCKS setting), manual (only programs and devices pointed at the proxy port)", CaptureWay.allCases.map(\.rawValue)))], required: ["action"]),
        AgentTool("list_apps", .reads, "Apps and processes that run now, with bundle ID, path and process ID, and whether each is captured.", [("search", text("Part of a name, bundle ID or path"))]),
        AgentTool("choose_apps", .changes, "Chooses which apps on this Mac are decrypted. Apps that were already open keep old connections: relaunch them afterwards.",
                  [("mode", text("selected: only the listed apps; allExcept: all but the listed; all: everything", CaptureMode.allCases.map(\.rawValue))),
                   ("add", list("Apps for the list", of: ["type": "object", "properties": ["app": text("Name (Slack), bundle ID (com.apple.Safari), path (/usr/bin/curl) or terminal command (curl)"), "pid": number("One process only"),
                                                                                        "hosts": list("Only these domains of the app"), "ports": list("Only these ports of the app", of: ["type": "integer"])]])),
                   ("remove", list("Names, bundle IDs or paths to take off the list")),
                   ("replace", flag("Empty the list first"))]),
        AgentTool("relaunch_app", .destroys, "Quits an app the normal way and opens it again, so that it makes new connections. The app may ask the user about unsaved work.", [("bundle_id", text("Bundle ID of a running app"))], required: ["bundle_id"]),
        AgentTool("setup", .changes, "One-time preparation. trust_certificate, install_extension, allow_wifi_name (for a phone's proxy profile) and allow_local_network (for servers and devices on the user's network) only bring up a question of macOS, or the place in System Settings, and the user must answer on the screen; status tells what is allowed. test sends one request through the inspector. certificate tells where the certificate is, and the line that makes terminal programs (curl, Node.js, Python) use the inspector.",
                  [("step", text("Which step", ["trust_certificate", "install_extension", "allow_wifi_name", "allow_local_network", "test", "certificate"]))], required: ["step"]),
        AgentTool("device_setup", .changes, "Prepares a phone, simulator, emulator, virtual machine or container, and tells what is left for the user to do there. phone, vpn and wireguard open the proxy to the local network. vpn serves any number of devices with the VPN their systems have built in.",
                  [("name", text("For vpn: the name of a device to add. Without it, the devices there are.")), ("device", text("Which device", ["phone", "vpn", "wireguard", "ios_simulator", "android_emulator", "android_emulator_undo", "docker"]))], required: ["device"]),

        // Traffic
        AgentTool("list_traffic", .reads, "Recorded requests, mail messages and connections, one short line each, newest first. Go on with before_id. `matched` counts all that the filter finds.",
                  [filter, ("limit", number("Default 50, at most 500")), ("before_id", text("Only older ones than this")), ("after_id", text("Only newer ones than this")),
                   ("order", text("Default newest", ["newest", "oldest"])), noise, session]),
        AgentTool("summarize_traffic", .reads, "Counts, failures, bytes and mean duration per group. The quickest first look at much traffic. by operation tells the calls of one GraphQL, JSON-RPC, gRPC or SOAP address apart; by noise shows what hide_noise would leave out.",
                  [("by", text("Default domain", TrafficSummary.Key.allCases.map(\.rawValue))), filter, ("limit", number("Groups, largest first; default 40")), noise, session]),
        AgentTool("get_exchange", .reads, "One request with its response: headers, bodies as text (cut at max_chars), files, sensitive data found, decoded web tokens (JWT: issuer, times, warnings), values decoded from base64, hex or gzip with their type (decoded), what rules changed.",
                  [("id", text("From list_traffic")), ("max_chars", number("Of each body; default 6000")), session], required: ["id"]),
        AgentTool("get_body", .reads, "A body in full or in parts, decoded and decompressed; also a file inside it, the messages of a connection (WebSocket, MQTT, UDP; format messages; of a changed one both the original and what was sent, and those dropped), a stream of server-sent events with the text a model wrote (format events), one JSON field.",
                  [("id", text("From list_traffic")), ("side", text("Default response", ["request", "response"])),
                   ("format", text("auto: indented JSON, text, or what is known of binary data", ["auto", "raw_text", "hex", "base64", "protobuf", "messages", "events"])),
                   ("json_path", text("Only this field: user.items.0.id, or a name at any depth")), ("file", text("Text of this file from get_exchange's files (uploads, attachments, also PDF and Office): its id")),
                   ("original", flag("As it was before rules or the user changed it")), ("offset", number("In characters")), ("max_chars", number("Default 20000, at most 100000")), session], required: ["id"]),
        AgentTool("compare_exchanges", .reads, "Lines that differ between two requests and between their responses.", [("a", text("ID")), ("b", text("ID")), session], required: ["a", "b"]),
        AgentTool("wait_for_traffic", .reads, "Waits until finished traffic matches, then lists it. For watching what an action causes: take last_id from status first, cause the action, then wait with after_id.",
                  [filter, ("after_id", text("Count from after this one; default: from now on")), ("count", number("How many to wait for; default 1")), ("timeout_seconds", number("Default 30, at most 50"))]),
        AgentTool("annotate_traffic", .changes, "Flags exchanges or comments on them, so the user finds them in the window (filter flagged:yes).",
                  [("ids", list("IDs")), ("comment", text("Empty removes it")), ("flagged", flag("Flag or unflag"))], required: ["ids"]),
        AgentTool("delete_traffic", .destroys, "Deletes recorded traffic from the current session, for good. To begin afresh without losing anything use sessions with action new.",
                  [("ids", list("IDs")), filter, ("all", flag("Everything"))]),
        AgentTool("send_request", .changes, "Sends a request through the inspector, new or a recorded one with changes, and returns the exchange. With from_id only name what differs; hidden secrets are sent as they were recorded, but only to the same server (scheme, host and port).",
                  [("from_id", text("Repeat this exchange")), ("method", text("Method")), ("url", text("Full URL")), ("set_headers", headers), ("remove_headers", list("Names")),
                   ("set_query", object("Query parameters")), ("set_json", object("JSON path in the body → value")), ("body", text("Whole new body")), ("body_base64", text("The same, for bytes")), ("max_chars", number("Of each body in the answer; default 6000")), session]),
        AgentTool("export_traffic", .changes, "Writes traffic to a file for other tools and returns its path. Formats: \(ExporterRegistry.all.map { "\($0.id) (\($0.name))" }.joined(separator: ", ")).",
                  [("format", text("Default har", ExporterRegistry.all.map(\.id))), filter, ("ids", list("Only these")), ("name", text("File name without extension")), session]),

        // Changing traffic
        AgentTool("set_interventions", .changes, "The main switch of rules, breakpoints and the bad network. Off after every start of the app; nothing is changed while it is off.", [("on", flag("On or off"))], required: ["on"]),
        AgentTool("list_rules", .reads, "All rules and breakpoints of the profile."),
        AgentTool("save_rule", .changes, "Makes a rule, or changes the one with `id` (then only what is given). A rule changes, answers, delays or blocks what its filter matches. If the filter asks for content (a plain word, body:), it also works on single messages of an open WebSocket, with the actions on the body, delay and block. Actions: \(ActionCoding.help)",
                  [("id", text("To change an existing rule")), ("name", text("Shown to the user and in the traffic it changed")), ("enabled", flag("Default true")), ("side", text("What it works on; default request", ["request", "response"])),
                   filter, ("actions", list("In order", of: ["type": "object", "properties": ["type": text("The action")], "required": ["type"]])), ("position", number("0 is first. Rules run in order"))]),
        AgentTool("save_breakpoint", .changes, "Makes a breakpoint, or changes the one with `id`. It holds matching messages until resolve_held decides, or the time limit passes (setting breakpointTimeout). The filter may be a plain word: it is looked for everywhere, also in tokens, base64, files and the files of a ZIP. If it asks for content, messages of an open WebSocket are held too: on_request those of the app, on_response those of the server. read_only in the answer names what the profile keeps it from seeing.",
                  [("id", text("To change an existing one")), ("name", text("Name")), ("enabled", flag("Default true")), filter, ("on_request", flag("Default true")), ("on_response", flag("Default false")), ("once", flag("Off after the first hit"))]),
        AgentTool("delete_rule", .destroys, "Deletes a rule or breakpoint.", [("id", text("ID from list_rules"))], required: ["id"]),
        AgentTool("list_held", .reads, "Messages held at breakpoints now, in full. With wait_seconds it waits for one. kind tells a WebSocket message. One without seconds_left is being edited by the user: leave it to them.", [("wait_seconds", number("At most 50")), ("max_chars", number("Of each body; default 6000"))]),
        AgentTool("resolve_held", .changes, "Decides on a held message: go_on (with the changes given, if any), answer (instead of the server), abort (close the connection). A WebSocket message has only a body: go_on, with body, body_base64 or set_json if it should change, or abort, which drops it and keeps the connection.",
                  [("id", text("From list_held; “all” with go_on lets all go on unchanged")), ("decision", text("What to do", ["go_on", "answer", "abort"])), ("method", text("Request")), ("url", text("Request")), ("status", number("Response or answer")),
                   ("set_headers", headers), ("remove_headers", list("Names")), ("set_json", object("JSON path in the body → value")), ("body", text("Whole new body")), ("body_base64", text("The same, for bytes"))], required: ["id", "decision"]),
        AgentTool("set_network", .changes, "Imitates a bad network for captured connections. Presets: \(NetworkConditions.presets.map(\.name).joined(separator: ", ")), Off. Single values go on top of the preset. real_packets makes the kernel lose packets of the whole Mac; macOS then asks for an administrator.",
                  [("preset", text("Starting point", NetworkConditions.presets.map(\.name) + ["Off"])), ("loss_percent", ["type": "number"]), ("latency_ms", number("Added delay")), ("jitter_ms", number("Random part of it")),
                   ("down_kbps", number("0: no limit")), ("up_kbps", number("0: no limit")), ("reset_percent", ["type": "number"]), ("offline", flag("No network")), ("dns_failure", flag("Names are not found")),
                   ("only_for", ["description": "Filter on app, host, port, device, scheme or pid. It stays for later calls, also after Off, until another is given; an empty text removes it"]), ("real_packets", flag("See above; false stops it")), ("ports", list("With real_packets: only these", of: ["type": "integer"]))]),

        // Settings, profiles, sessions
        AgentTool("get_settings", .reads, "All settings of the current profile: scope (apps, hosts, ports), conditions, tls, ingress, storage, the window's filter, saved filters, noise (what hide_noise and the window leave out: kinds, hosts, apps)."),
        AgentTool("update_settings", .changes, "Changes settings; name only what changes, in the form get_settings shows. null brings the default back. Lists are replaced as a whole.", [("settings", object("For example {\"scope\": {\"includeHosts\": [\"api.example.com\"]}, \"tls\": {\"http2\": false}}"))], required: ["settings"]),
        AgentTool("profiles", .destroys, "Profiles hold all settings, filters, rules and breakpoints. create copies the current one and switches to it.",
                  [("action", text("What to do", ["list", "use", "create", "delete"])), ("name", text("Name or ID"))], required: ["action"]),
        AgentTool("sessions", .destroys, "Recorded traffic in files. new begins an empty one and keeps the old; save copies the current one to a file; use_profile takes over the settings a session was recorded with; delete is for good.",
                  [("action", text("What to do", ["list", "new", "save", "delete", "import_har", "use_profile"])), ("name", text("Session name, or for save the file name")), ("path", text("import_har: the HAR file"))], required: ["action"]),
        AgentTool("pinning", .reads, "Which apps refuse the inspector's certificate for which hosts, and the likely reason (certificate pinning, own certificate store). With scan_app it looks for signs in an app's files.",
                  [("scan_app", text("Path of an app")), ("only_refused", flag("Default true"))]),
        AgentTool("forget_refusals", .changes, "Tries again to decrypt hosts that pass untouched because an app refused the certificate. For after the certificate was trusted or the app restarted."),
        AgentTool("show_user", .changes, "Shows something in the app's window: a page, an exchange, or traffic with a filter.",
                  [("page", text("Page", ["traffic", "setup", "apps", "rules", "breakpoints", "network", "devices", "pinning", "sessions", "settings", "agents", "serial", "wifi", "bluetooth"])), ("exchange_id", text("ID")), ("filter", text("Filter text for the list"))]),

        // Modules beside the web traffic
        AgentTool("list_modules", .reads, "What else can be watched besides network traffic: serial port, Wi-Fi, Bluetooth. With state, options and how each is used."),
        AgentTool("start_module", .changes, "Starts a module. Bluetooth asks the user for permission the first time; opening a serial port restarts many boards.",
                  [module, ("options", object("From list_modules, for example {\"port\": \"/dev/cu.usbserial-10\", \"speed\": \"9600\"}"))], required: ["module"]),
        AgentTool("stop_module", .changes, "Stops a module; its records stay.", [module], required: ["module"]),
        AgentTool("list_records", .reads, "What a module recorded: the latest that match, or the next after after_id. With wait_seconds it waits for one.",
                  [module, recordFilter, ("limit", number("Default 50, at most 500")), ("after_id", number("Only newer ones, oldest first")), ("wait_seconds", number("At most 50"))], required: ["module"]),
        AgentTool("get_record", .reads, "One record in full: fields, text and hex.", [module, ("id", number("From list_records")), ("max_chars", number("Default 6000"))], required: ["module", "id"]),
        AgentTool("send_to_module", .changes, "Sends to the device on the serial port. It acts on a real device: only what the user asked for.",
                  [module, ("text", text("Text to send")), ("line_end", text("Added to text; default lf", ["lf", "cr", "crlf", "none"])), ("base64", text("Bytes instead of text"))], required: ["module"]),
        AgentTool("import_records", .changes, "Reads a file into a module: pcap and pcapng with Wi-Fi frames, PacketLogger and btsnoop logs for Bluetooth.", [module, ("path", text("The file"))], required: ["module", "path"]),
        AgentTool("export_records", .changes, "Writes records to a file with one JSON object per line, in the folder Agent Files.", [module, recordFilter, ("name", text("File name"))], required: ["module"]),
        AgentTool("clear_records", .destroys, "Deletes the records of a module. They are only in memory.", [module], required: ["module"]),
    ]
}
