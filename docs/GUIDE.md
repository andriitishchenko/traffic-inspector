# Traffic Inspector: user guide

How it works inside: [ARCHITECTURE.md](ARCHITECTURE.md).

- [First steps](#first-steps)
- [Finding things](#finding-things)
- [Serial port, Wi-Fi, Bluetooth](#serial-port-wi-fi-bluetooth)
- [Changing traffic](#changing-traffic)
- [Phones](#phones)
- [VPN for several devices](#vpn-for-several-devices)
- [SSL pinning](#ssl-pinning)
- [AI agents](#ai-agents)
- [Profiles, sessions, export](#profiles-sessions-export)
- [Limits](#limits)

## First steps

1. **Setup** page, from top to bottom: trust the certificate (macOS asks for your password), choose how traffic gets here, choose apps, press **Test**.
2. Press **Start**. Restart apps that were already open: they keep their old connections.
3. To finish, press **Stop** or **Everything off**. Quitting does the same: it puts the Mac's proxy setting back, stops the extension and ends real packet loss (macOS asks for the password), and tells you when something could not be put back. To undo the setup: **Setup → Remove Trust**, and **Uninstall** for the extension.

| Way in | Captures | Needs |
|---|---|---|
| System extension | Every TCP connection of the chosen apps, mail too | `make install`, approval in System Settings |
| System proxy setting | Web traffic of apps that follow the Mac's proxy setting; mail and other protocols of apps that also use its SOCKS setting | Nothing |
| Only what is pointed here | Programs, simulators and devices you set to the proxy, port 8899 (HTTP and SOCKS5) | Their setting |

An app that is not chosen is never decrypted. While the engine is not running, or does not answer, the extension lets everything go direct. If the extension is switched off in System Settings, the app says so and stops.
After an update of the app, the extension is brought up to date when the app opens. If macOS refuses, the older one goes on working, and **Setup** tells why.
If the app crashes while the system proxy setting is in use, the old setting comes back by itself a moment later. After a power failure, open the app: it puts the setting back.

## Finding things

The list is grouped by domain; the menu above it switches to app or device. The search field takes words and conditions:

```
host:example.com method:POST status:4xx          all must match
app:Slack OR app:Mail                            either
-host:cdn.example.com                            not
header.x-api-key:abc  cookie.sid:x  form.name:x  json.user.id:5  query.page:2
path:/v1/  url:/items\/\d+/                      part of the path; regular expression
size:>1M  duration:>500  time:<60                more than, less than
file:pdf  sha256:9f86…  content:invoice          files: names (also inside archives), hash, text (also PDF, Office, in ZIP)
from:ann@example.com  subject:report             mail
```

Words are also found in headers, in tokens (JWT), in decoded base64 and hex, and in bodies (three letters or more, in the first 256 KB of each body or file; `body:` looks through 4 MB, which takes longer). **Conditions** builds the same with menus, nested with all / any. Filters can be saved.
**Noise** hides what is seldom looked for: analytics, advertising, pictures and scripts, system checks, CORS preflights, DNS and more. Choose the kinds in its menu; add a host or an app with a right click → Filter. Everything is still recorded, and what is flagged, commented, changed by a rule or holds sensitive data is never hidden. In the search bar: `format:graphql operation:GetUser -noise:*`.

Requests that carry JSON Web Tokens (JWT) get a **Tokens** tab: the content in readable form, issuer, dates, and a warning when a token had expired, never expires or is not signed. It looks in headers, cookies, the URL, bodies and WebSocket messages. Signatures are not checked, and encrypted tokens (JWE) show only their header.

Other values in base64, hex or compressed form get a **Decoded** tab: where each was found, how it was encoded, what it is (JSON, text, picture, PDF, …), and its content. What is really encrypted stays unread.

A filter only hides. What is captured at all is decided on **Apps and hosts**.

A mail connection is a line of its own, `SESSION`, beside those of its messages: its **Messages** tab shows every command and answer, logins too. Other protocols are lines with the method `STREAM`; when the protocol is recognized its name is the scheme, as in `scheme:postgres`.

**Streams and sign-ins.** Group by "Stream or sign-in" to see a video with all its playlists, segments and keys, or the steps of an OAuth sign-in from the first page to the token, as one entry. `chain:` filters for one. Sign-ins of the same client are one entry.

## Serial port, Wi-Fi, Bluetooth

These modules stand beside the web traffic, each with a page of its own under "Other sources". They do nothing until started. Their records are kept in memory only; Export writes them as one JSON object per line.

- **Serial port**: shows what a device sends, line by line or raw, and sends to it. Opening a port restarts many boards. Only one program can have a port open.
- **Wi-Fi**: the networks around with channel, signal and security. Names need the permission Location Services. Frames are read from pcap and pcapng files; they are not captured live, because that cuts the Mac off its network.
- **Bluetooth**: LE devices around that announce themselves. The packets of other programs' connections are read from PacketLogger (`.pklg`) and Android btsnoop logs; macOS offers no way to see them live.

Of a file the first 50,000 packets are read.

The filter takes words and `name:value`, for example `kind:network signal:>-60 -title:guest`.

A new module implements `InspectorModule` (Sources/InspectorModules) and is added to `ModuleRegistry`, `Page` and the `module` argument of the agents' tools.

## Changing traffic

Nothing is changed until the wand in the toolbar is on, and it is off after every start of the app.

- **Rules**: headers, cookies, URL, body, JSON fields, status, an answer without the server, delay, block. Right-click a request → **Change** makes one from it. They work from top to bottom: a later rule, and every breakpoint, sees what the earlier ones made of the message. A condition on the API format, the operation, files or sensitive data needs the whole body, as one on the body does.
- **JSON fields**: in the **Tree** view of a body, right-click a value → **Always Set This Field…**, in every item of its list, or wherever the key appears. Paths can be typed too: `player.health`, `items.*.hp`, `**.health`; a backslash before a dot or asterisk that belongs to a key. If a message has no such field, its Overview says so.
- **Breakpoints** hold a request or response until you let it go on, changed or not, or answer it yourself. They go on by themselves after a time limit; it stands still while you edit one, and **More Time** starts it again. When the app hangs up first, the message is dropped: it does not reach the server later.
- **Anything contains** in a rule or breakpoint, or a plain word, looks everywhere in a message, without a size limit of its own: URL, headers, the body, files with their text (also PDF and Office), and inside what is written in base64, hex, `%40`, `\u0040`, gzip or zlib, also one in another: tokens (JWT), `Basic` logins, SAML. Also in the files of a ZIP, up to 16 MB of them. Not in encrypted content, and answers that never end (server-sent events, gRPC). Of these, and of a gRPC request or an answer in lines of JSON (NDJSON) that has not ended after two seconds, a rule can change the head or replace the whole body. To look into a body it must first arrive in full: add a domain, and other traffic is not slowed down.
- **WebSocket**: rules and breakpoints work on single messages, up to 4 MB, if their filter asks for content: **Anything contains**, or a condition on the body. A filter of only a domain is about the connection. Of the actions, those on the body, delay and block count; a blocked or aborted message is dropped and the connection stays. While one is held, those behind it wait too. The list of messages shows the original and what was sent.
- **Bad network**: loss, latency, speed, broken connections, outages, no DNS; by app, host or device. A proxy cannot lose the TCP packets of this Mac's apps, so the pauses that loss causes are imitated. Real packets are lost for devices on the VPN, and for the whole Mac with **Lose Real Packets** (asks for an administrator).
- **Mail** goes through the same rules: a blocked message is refused with an error, and the server never gets it.

The original and the changed message are both kept; see **Changes**.

## Phones

1. **Phones, emulators, VMs**: switch on **Accept devices from the local network** and press Start.
2. On the phone, in the same Wi-Fi, scan the code and follow the page. An iPhone gets two profiles: the certificate, and the proxy for your Wi-Fi network. The name of the network is filled in once you press **Allow…** on that page of the app and confirm Location Services, because macOS counts the name as a location; otherwise type it on the phone. On Android set the proxy by hand. The certificate alone sends no traffic here.
3. iPhone: switch the certificate on in Settings → General → About → Certificate Trust Settings.

Afterwards remove the profile **Traffic Inspector: Wi-Fi proxy**, or the phone has no internet in that network while the inspector is not running. When the Mac's address changes, get the proxy profile again.

## VPN for several devices

The proxy setting covers one Wi-Fi network and the apps that respect it. The VPN covers all apps, for as many phones, computers and virtual machines at a time as you add. Nothing to install: the systems have the VPN built in (IKEv2).

1. **Phones, emulators, VMs** → **Accept devices from the local network**, then **VPN server**. Press Start.
2. Type a name, **Add Device**, and open its link or code on the device.
3. iPhone, iPad, Mac: install the profile **Traffic Inspector: VPN and certificate** from that page, trust the certificate **Traffic Inspector CA …**, turn on the VPN **Traffic Inspector VPN**. Android 13 or later, Linux: type in the values that the page shows.

Every device has its own link and secret, and appears in the traffic under its name. Do not give one link to two devices: the second would push the first out. The page comes over plain HTTP, so open it in a network you trust. **Remove** ends the device's connection at once. Stop, or quitting the app, tells the devices to disconnect.

The VPN uses UDP ports 500 and 4500 of this Mac and serves the local network only. It cannot run next to another VPN server on this Mac. The VPN and WireGuard servers run only while **Accept devices from the local network** is on.

## SSL pinning

The **SSL pinning** page shows which apps refuse the certificate for which hosts, with the likely reason, and looks for signs in an app's files. A host that is refused then passes untouched, so the app keeps working. Pinning is not circumvented.

Phones and virtual machines appear as one app each, but their programs are told apart by how they open TLS: one that refuses does not stop the others from being read. After the certificate is installed on a device, a host it refused before is tried again by itself: at first after a minute, later less often. **Forget and Try Again** does it at once.

## AI agents

The page **AI agents** has two steps:

1. Choose what agents may do: nothing (the default), look, or full control. Agents cannot change this themselves.
2. Copy the line or the settings for your program (Claude Code, Claude Desktop, Cursor, VS Code, Codex, any other with MCP) and connect it.

Then ask in your own words: *"Look at what Slack sends while I open a channel, and tell me what fails."* The agent learns the rest from the app: it gets a guide, and a list of what is still missing. It opens the app when it needs it, and works in the same session and settings as you; the page lists every call.

You are still asked by macOS to trust the certificate and to approve the extension.

- **Nothing is hidden**: agents see everything decrypted, passwords, tokens and cookies too, and what an agent reads goes to the company behind it. Exported files hold them as well: look through a file before you pass it on.
- **Files**: agents write exports to, and let rules read files from, only `Agent Files` in the data folder.
- An agent that can run commands on this Mac could open the session files directly. The choice on the page does not protect from that.

Agents without MCP, and scripts, use the same tools from a shell. The tool is inside the app:

```bash
alias inspector="'/Applications/Traffic Inspector.app/Contents/Helpers/inspector'"
inspector guide
inspector call list_traffic '{"filter": "status:5xx"}'
```

`inspector mcp --headless --all` runs without the app, for example on a build machine: only programs pointed at the proxy, or the system proxy setting.

## Profiles, sessions, export

- A **profile** is all settings, filters, rules and breakpoints. Switch in the toolbar or the menu bar. How devices connect (access from the network, VPN, WireGuard, the proxy port) belongs to the Mac and stays as it is when you switch. No keys and no traffic in it.
- A **session** is recorded traffic with a copy of its profile. Opened ones have their own window and do not disturb the capture. **Use Its Profile** takes the settings over. A saved session can have a password.
- **Export** what the filter shows, the selection or everything: HAR, JSON lines, CSV, mail, files with a list, cURL. Nothing is hidden in them, passwords, tokens and cookies included, so look through a file before you pass it on. HAR files can be opened too.

Sessions hold everything in readable form. They are in `~/Library/Application Support/TrafficInspector`, for your account only, and are deleted after 7 days (Settings).

## Updates

When the app opens, it asks GitHub for the latest release, and says something only if that is newer. **Traffic Inspector → Check for Updates…** does the same at any time. A newer one is downloaded if you agree, and its checksum and the developer's signature are checked. Then the macOS Installer opens. It closes a running Traffic Inspector without asking, by force if that takes more than 15 seconds, so capturing ends, and opens it again when it has finished. A build made with `make run` is not signed and cannot update.

## Limits

- DNS and other UDP are recorded for devices on the VPN. For apps on this Mac there is an experimental switch in Settings: the system extension then passes on all UDP of the captured apps. It is off. Streams like those of calls pass without loss, but real calls are not yet tried. **Stop** and quitting end the open UDP sockets of these apps, so a call has to connect again; a crash of the app does not. Names that macOS looks up for an app may show as those of the system. SSH is seen but not decrypted.
- WebTransport needs HTTP/3 and cannot be read.
- The sound and picture of calls (WebRTC) are encrypted between the two ends: only packets, losses and jitter are shown.
- Beside another transparent proxy, do not capture that proxy's own connections: taking them would make a loop. Choose *Everything except the apps on the list* and put the proxy on the list, or capture only chosen apps.
- Devices do not reach what this Mac serves only to itself (`localhost`, `127.0.0.1`), or anyone on the network could. A rule *Send to another host*, a port for a server or the Mac's address on the network leads there.
- QUIC (HTTP/3) cannot be read. Captured apps are refused it and use HTTP/2.
- Android apps trust an added certificate only if they were built that way. iOS needs the extra switch in Certificate Trust Settings.
- The built-in VPN needs a system with IKEv2 and a pre-shared key: iOS, iPadOS, macOS, Android 13 or later, Linux. The client of Windows cannot do that. WireGuard is there for the others, one device at a time.
- Inside the VPN names lead to IPv6 addresses only while this Mac has IPv6 itself. A WireGuard device set up before needs the new code scanned once. UDP other than QUIC passes and is recorded, but rules do not change it.
- Bodies over the limit (64 MB) pass in full but only their beginning is kept, and rules do not change them.
