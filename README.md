<p align="center"><img src="docs/icon.svg" width="112" alt=""></p>

<h1 align="center">Traffic Inspector</h1>

<p align="center">See, search and change the network traffic of your Mac's apps, phones and simulators.<br>
A native macOS app, with tools for AI agents built in.</p>

<p align="center"><a href="#quick-start">Quick start</a> · <a href="docs/GUIDE.md">User guide</a> · <a href="docs/ARCHITECTURE.md">Architecture</a></p>

<p align="center"><a href="https://ko-fi.com/W3R22DEK1W?utm_source=traffic-inspector-readme"><img src="https://ko-fi.com/img/githubbutton_sm.svg" alt="Support me on Ko-fi"></a></p>

![The main window: decrypted requests of an app, and the content of a JWT found in one of them](docs/images/main-window.png)

Traffic Inspector decrypts the connections of the apps **you choose**, names what is spoken in them, and lets you hold, edit or block any message on the way. Everything stays on your Mac.

> Use it for your own apps and devices, or for those you may test.

## Key features

### Capture what you need, and nothing else

- **Chosen apps, without proxy settings.** A system extension takes every TCP connection of the apps you pick, mail included. Other apps are never decrypted.
- **Or through a proxy**: the Mac's proxy setting, or port 8899 (HTTP and SOCKS5) for whatever you point at it.
- **Phones and other devices**: iPhone and Android by a QR code, a built-in IKEv2 and WireGuard VPN, iOS Simulator, Android emulator, virtual machines, Docker.

### Read more than HTTP

- **Web**: HTTP/1.1, HTTP/2, WebSocket, gRPC, GraphQL, JSON-RPC, SOAP, server-sent events, HLS, DASH, DNS over HTTPS, WebDAV, OAuth. Operations are shown by name, and an error inside an answer counts as a failure even with status 200.
- **Mail**: SMTP, IMAP and POP3, with TLS or STARTTLS, as messages with attachments.
- **Any other TCP protocol**, message by message, also when TLS begins in the middle of a connection: PostgreSQL, LDAP, XMPP, FTP, MQTT and more.

### Find any text, even when it is encoded

- One search looks through URLs, headers, bodies, files (PDF, Office), JWTs, and values in base64, hex or compressed form.
- **Tokens** and **Decoded** tabs show what is inside, with a warning about expired and unsigned tokens.
- Conditions such as `host:example.com method:POST status:4xx json.user.id:5`, saved filters, and a **Noise** switch for analytics, ads and system checks.
- Comparison of two requests, grouping by domain, app, device, API operation or sign-in.

### Change traffic on the way

![A request held at a breakpoint, with buttons to edit it, let it go on or abort it](docs/images/breakpoint.png)

- **Breakpoints** hold a request, a response or a single WebSocket message. Edit it, answer it yourself, or drop it. A breakpoint can wait for any text, for example an email address inside a token.
- **Rules** set headers, cookies, JSON fields, bodies and statuses, redirect to another server, answer without one, delay or block. They work on mail too.
- **Bad network**: latency, speed, broken connections, outages, no DNS, for one app or host, and real packet loss for the whole Mac.
- **Compose and repeat** any request, or copy it as cURL.

### Let an AI agent do the work

- An MCP server and a command line offer the same functions as the window: *"Look at what this app sends when I sign in, and tell me what fails."*
- Off until you allow it, with a list of every call. Agents see traffic decrypted, as you do.
- Runs without a window too, for scripts and build machines.

### And also

- **SSL pinning**: shows which apps refuse the certificate and why, and lets those connections pass so that the app keeps working. Pinning is not circumvented.
- **Certificate test**: finds apps that accept a bad certificate.
- **Sessions** with an optional password, HAR import, export to HAR, JSON lines, CSV, cURL, mail and files.
- **Serial port, Wi-Fi and Bluetooth** monitors beside the web traffic.

## Quick start

Requires macOS 15 or later. To build: Xcode with Swift 6, and [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`).

```bash
make run
```

This builds and opens the app without signing. Everything works but the system extension. Then, in the app:

1. **Setup**: trust the certificate (macOS asks for your password) and choose how traffic gets here. In this build, take the system proxy setting.
2. **Apps and hosts**: choose the apps, and restart those that were open.
3. Press **Start**.

**Stop**, **Everything off** and quitting put the network settings back. **Setup → Remove Trust** undoes the certificate.

### With the system extension

macOS loads it only from a signed and notarized app, so you need an Apple Developer account. Put your team and identifiers in `project.yml`, `scripts/ExportOptions.plist` and the `Makefile`, copy `.env.example` to `.env` and fill it in (or store a notarytool profile named `traffic-inspector`), and run `make install`.

| Command | Result |
|---|---|
| `make run` | Unsigned build, opened. Everything but the system extension |
| `make release` | Release build signed with Developer ID, in `build/export` |
| `make install` | The same, notarized by Apple and put in `/Applications` |
| `make pkg` | Notarized installer, `build/TrafficInspector-<version>.pkg` |
| `make test` | All tests |
| `make cli` | The engine alone, printing to the terminal |

### Release on GitHub

A tag such as `v1.0.0` starts [the release workflow](.github/workflows/release.yml): it runs `make pkg` on GitHub's Mac and puts the installer in Releases, then writes its version and checksum to [the Homebrew cask](Casks/traffic-inspector.rb) in `main`. The tag must match `MARKETING_VERSION` in `project.yml`.

It needs an environment named `release` (Settings → Environments) with these secrets. Let it take only tags `v*`, and require your approval.

| Secret | Value |
|---|---|
| `CERTIFICATES_P12` | The certificates Developer ID Application and Developer ID Installer with their keys, in one `.p12` file, as base64 |
| `CERTIFICATES_PASSWORD` | The password of that file |
| `ASC_KEY_P8` | The text of an App Store Connect API key (`.p8`), for notarization |
| `ASC_KEY_ID`, `ASC_ISSUER_ID` | The identifiers of that key |
| `APP_PROFILE`, `EXTENSION_PROFILE` | The Developer ID provisioning profiles of the app and of the system extension, as base64. Xcode makes them on a Mac at the first `make release` and keeps them in `~/Library/Developer/Xcode/UserData/Provisioning Profiles` |

`scripts/release-secrets.sh <owner/repository>` makes the values of the certificates and keys, and puts them into that environment.

## Connect an AI agent

Choose what agents may do on the page **AI agents**, and copy the settings for your program from there. From a shell:

```bash
alias inspector="'/Applications/Traffic Inspector.app/Contents/Helpers/inspector'"
inspector guide
inspector call list_traffic '{"filter": "status:5xx"}'
```

## Your data

- Traffic is recorded in `~/Library/Application Support/TrafficInspector`, readable for your account only, and deleted after 7 days unless you change that.
- The certificate authority is made on your Mac, and its key stays there.
- The app has no telemetry. By itself it only asks GitHub for the latest release when it opens; everything else it sends is what you ask for, such as **Test** (to example.com). An AI agent you connect passes what it reads to the company behind it.
- Rules and breakpoints are off after every start.

## Limits

- QUIC (HTTP/3) cannot be read; captured apps are refused it and use HTTP/2.
- Apps with SSL pinning, and Android apps not built to accept added certificates, stay encrypted.
- Protocols other than HTTP and mail are recorded but not changed.
- Recording UDP of this Mac's apps is experimental.

All of them, with the reasons: [user guide](docs/GUIDE.md#limits).

## Documentation

- [User guide](docs/GUIDE.md): every page of the app, the filter language, phones, VPN, agents
- [Architecture](docs/ARCHITECTURE.md): how it is built and how to extend it
