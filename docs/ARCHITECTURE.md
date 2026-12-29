# Traffic Inspector: architecture

## Goals that shape the design

1. The engine runs, and is tested, without the app, a code signature or a system extension.
2. A new protocol, ingress, analyzer or export format is added in one place, behind a protocol.
3. A failure never takes the user's network down: anything the engine cannot handle goes direct.
4. A message can be held, changed and only then sent. This is the default path, not an add-on.

## Layers

```
App (SwiftUI)            CLI (`inspector`)
      \                     /
       InspectorAgent             the agents' tools, MCP, the socket between CLI and app
              |
       InspectorEngine            networking: ingress, TLS, relays, pipeline
              |
       InspectorCore              models, filters, rules, parsers, storage, export
Extension (system extension)      imports InspectorCore only; routes flows to the engine; no keys, no plaintext
```

Dependencies point down only. `InspectorCore` imports no networking, `InspectorEngine` no UI.

## Path of a connection

```
Ingress            ConnectionHandler          Session                 Interceptors        Observer
 transparent (NE) ┐                    ┌ TLS both legs ─ HTTP/1.1 ┐
 HTTP proxy       ├─ source, host,  ─► │                 HTTP/2   ├─► rules ─► pauses ─► SessionStore
 SOCKS5           │  port, bytes       │                 SMTP     │   (hold, change,      + analyzers
 reverse port     │                    │                 IMAP/POP3┘    answer, drop)
 VPN, WireGuard   ┘                    └ tunnel (not selected, refused, unknown)
```

- **Ingress** ends every way in with one call, `ConnectionHandler.handle`. The extension uses the HTTP proxy
  ingress (`CONNECT` plus a secret token and the source process), so there is one way in to maintain.
- **CaptureScope** decides inspect or tunnel, from the source, host and port.
- **Upstream first**: the origin's certificate is verified before the app sees ours. Both legs speak the
  protocol the origin and the app agree on.
- **ByteStream** is the only transport the byte protocols know (HTTP/1.1, mail, WebSocket). It can be
  upgraded to TLS in place, which is what STARTTLS needs.
- **Everything else** goes through `Splice`, which relays both ways and stops when it finds a mail greeting or a TLS handshake: the first
  goes to `MailSession`, after the second both sides are upgraded and it goes on. `StreamLog` records it, `ProtocolGuess` names it.
- **HTTP/1.1 and HTTP/2** meet in `HTTPExchangeRelay`: one implementation of capture, rules and pauses.
- **Mail** messages go through the same `InterceptorChain` as HTTP, as an exchange whose request body is
  the MIME message.
- `MailLog` turns a mail connection into its transcript, logins included; messages in it are only named by their size, as they are exchanges of their own.

## Extension points

| To add | Implement | Register in |
|---|---|---|
| A way in | anything that calls `ConnectionHandler.handle` | `Engine.open` |
| A protocol | a session over two `ByteStream`s, as `MailSession` | `ConnectionHandler.handle` |
| Something that changes traffic | `Interceptor` | `Engine.chain.interceptors` |
| Something that reads finished traffic | `ExchangeAnalyzer` | `AnalyzerRegistry` |
| An export format | `Exporter` | `ExporterRegistry` |
| A filter field | a `FilterField` case | `FilterEvaluator` |
| A rule action | a `RuleAction` case | `RuleAction.templates` and `Coding.decode`; the compiler asks for the rest: `RuleAction`, `RuleEngine`, `Coding.encode`, `ActionEditor` |
| A tool for agents | an `AgentTool` in `ToolList.swift` | `AgentTools.run` |
| A page of the app | a `Page` case and its view | `MainView.page`, `Sidebar` |

## State

| What | Where | Lifetime |
|---|---|---|
| Profile (settings, scope, filters, rules) | `Profiles/<id>.json` | Until deleted. No keys, no traffic |
| Session (traffic, plus a copy of the profile) | `Sessions/<date>.tisession`, SQLite | Until deleted or the retention limit |
| CA certificate and key | `CA/`, key mode 0600 | Until reissued. Never in a profile, session or export |
| What agents may do | the app's preferences | Until changed by the user |
| "Interventions on" (rules, pauses, bad network) | memory | Off after every start |

### Changing saved formats

Profiles and sessions of older versions must keep loading.

- A new field of `Profile` or of one of its settings groups (`CaptureScope`, `TLSSettings`, `IngressSettings`, `StorageSettings`,
  `NetworkConditions`) needs a default value, and a line in `Profile.init(from:)` if it is in `Profile` itself. Missing fields get the default.
- A new field of `Exchange`, `Rule`, `Breakpoint` or `AppRule` must be optional.
- A profile that cannot be read is reported and left alone, never overwritten.

## Recording

```
relay ─► Recorder (one queue) ─► analyzers ─► SessionStore: writing connection ─► window, agents
                                                   └► index, later, on a queue of its own
```

- An exchange and its bodies are stored in one transaction. The full-text index takes many times longer than everything else, so it comes after.
  What is not in it yet is in `SessionStore.unindexed`, and `TrafficSearch` looks through those directly: a search misses nothing meanwhile.
- An index that is not finished when a session is closed goes on when the file is opened for writing. Saved copies come without one, for the same reason.
- Reading has a connection of its own, so the window does not wait for the recording.
- `deleteAll` starts the file anew. Emptying a table with its index takes about a minute for a gigabyte.
- What waits to be stored is limited: over 512 MB (`Recorder.mostWaiting`) exchanges are kept without their bodies, and say so.
- Messages of one connection are limited too (`Transcript`): 20,000 or 64 MB for WebSocket, 5,000 or 4 MB for bytes that are not taken apart.

## Threads

Everything is built in the Swift 6 language mode, so the compiler checks what crosses threads. State that several threads use is in a `Guarded` value
(`InspectorCore`), which cannot be reached without its lock. `@unchecked Sendable` is only for types the compiler cannot follow:

- types that live on one event loop or queue (`StreamBridge`, `TunnelNetwork`, `VPNServer`, `WireGuardServer`, `TCPFlowRelay`),
- types used by one task at a time (`StreamReader`, `HTTP1Server`, `HTTP2Exchange`, `MailSession`),
- types with a lock beside several values that change together (`SessionStore`, `PinningTracker`, `Splice`, `Engine`).

A callback of a system framework that is not marked `@Sendable` takes over the isolation of the code around it and ends the program when it is called
on another thread. In `@MainActor` types, write `{ @Sendable … in }` for those.

## The app

- `AppModel` owns the engine and is the only place that starts, changes and stops it. Every profile change is saved and applied 0.4 s later.
- `TrafficModel` is one session on the screen: the live one, or one per opened file. New exchanges arrive in batches four times a second.
  Filtering, sorting, grouping, formatting and diffs run beside the main thread. A session of 50,000 exchanges opens and stays responsive.
- Text conditions look at the URL, app, names and subjects; the full-text index of the store adds the first 256 KB of each body and file.
- Work on a session that may take long (clearing, importing, saving, filtering) is either quick by design or beside the main thread. A filter whose
  query has changed stops at once: `TrafficSearch` looks whether its task was cancelled.
- `App/Screenshots.swift` (debug builds) brings the app into a given state from the command line, for checking the interface.
  `INSPECTOR_HOME` moves all data to another folder.

## Agents

```
MCP client ─ stdin/stdout ─ `inspector mcp`  ┐                              ┌ AppModel
shell ─────────────────────  `inspector call` ┴ control.sock ─► AgentTools ─► AgentHost
MCP client ─ stdin/stdout ─ `inspector mcp --headless` ───────► AgentTools ─┘ HeadlessHost
```

- `AgentTools` is the one implementation of all tools. It knows only `AgentHost`; the app and the engine without the app both are one.
- `inspector mcp` answers the protocol itself and passes only calls on, so a client that lists the tools at its start does not open the app. The first call does.
- The socket file is mode 0600 and both sides check that the other runs as the same user. One JSON object in, one out, one call per connection.
- `AgentPolicy` is checked in the app at every call. There is no tool to change it. It guides agents; it is no wall against programs of the same user, who can read the files of the app anyway.
- Everything an agent sees of an exchange goes through `Render`, which only shortens. Nothing is hidden, from agents or in exports: seeing traffic decrypted is what the app is for.
- Traffic is written by strangers and may try to talk an agent into something. So agents' rules read files only from `Agent Files`, and exports never overwrite.
- Errors say what to do instead. Unknown arguments, settings and filter fields are errors: an agent does not notice a typing error that is ignored.
- Filters are the text of the search bar; `FilterCoding` turns to a tree only for what the text cannot say. Nothing waits longer than 50 seconds: clients give up after 60.

## The extension and the engine

- The app sends `ExtensionSettings` (port, a token that is new for every run, scope). The extension keeps them in memory only.
- `ExtensionSettings.route` decides before anything is read. Flows that are not to be inspected are given back to the system.
- The extension holds one connection to `inspector.control` open. When it breaks, all new flows go direct; it tries again every two seconds, as long as the app is there.
- A flow the engine does not accept, or does not answer within five seconds, is connected to its server directly.
- After a refusal `PinningTracker` lets the host pass untouched per app name, host and `ClientHello.fingerprint`. Programs that share a TLS library and its settings share the fingerprint, and so the decision. Only devices are tried again on a timer, because the engine cannot see when they get the certificate; trust on this Mac clears the list in `refreshTrust`.
- UDP 443 of inspected apps is refused, so that they fall back from QUIC.
- System services such as WebKit's networking process connect on behalf of an app. `ProcessLookup` finds that app.

## Details worth knowing

- Many clients check a certificate only after the handshake. Their first bytes, not the handshake, prove that it was accepted.
- `zstd` is taken out of `Accept-Encoding`, and WebSocket compression out of the handshake: the system cannot decode them.
- `Tunnel.swift` is what a device gets inside a VPN, whichever protocol carries its packets: `TunnelNetwork` answers ping, forwards DNS (answers for SVCB and HTTPS records are empty, and for AAAA while this Mac has no IPv6), refuses UDP 443 (QUIC), passes other UDP on unchanged, and has its own TCP (retransmission, congestion window), so lost packets are really lost. IP packets in through `receive`, out through a closure. A new protocol needs only that.
- `VPNServer` (IKEv2, RFC 7296; packets RFC 4303) serves any number of devices, each a session with a `TunnelNetwork` of its own, all on one event loop. It only answers, never starts an exchange except the farewell. `IKE.swift` holds the messages and the cryptography, bytes in and bytes out. It sends NAT hashes that never match, so clients put their packets into UDP: raw ESP would need administrator rights. Groups 19, 20, 31; AES-GCM, or AES-CBC with SHA-256.
- The system proxy setting outlives a crash, so `SystemProxy.startGuard` runs `inspector guard-proxy <pid>` beside the program that set it. It waits for the end of that program and puts the setting back if the program did not. `system-proxy-owner` tells whose setting it is, a lock file keeps two changes apart.
- `VPNDevices` keeps names and secrets in `vpn.json` next to the authority's key (0600). They are not in a profile, a session or an export, and the agents' tools do not show them. The random token in a device's link is what protects its page.
- `WireGuardServer`: one device, for systems whose own client cannot connect.
- `SystemProxy` writes the old setting to a file before it changes anything, and removes the file only when the setting is back.
- `Engine.start`, `apply` and `stop` run one after another, whoever calls them.
