import Cocoa
import Foundation

// OpenVeto Native macOS Menu Bar Agent (zero external dependencies)
// AppKit NSStatusBar companion for the OpenVeto desktop approval surface.

private let appBundleID = "dev.opentiara.menubar"
private let appVersion = "OpenVetoMenuBar 1.0"

// MARK: - Data Models (Sendable value types)

struct RuntimeConfig: Sendable {
    let baseUrl: String
    let token: String
}

struct PendingTicket: Sendable {
    let id: String
    let agent: String
    let action: String
    let summary: String
    let riskLevel: String
}

struct FirewallBlockEvent: Sendable {
    let id: String
    let ruleId: String
    let agent: String
    let toolName: String
    let targetSummary: String
    let reason: String
    let decision: String
}

struct FirewallSummary: Sendable {
    let enabled: Bool
    let mode: String
    let blockCount: Int
    let allowlistCount: Int
    let privacyPiiEvents24h: Int
    let privacyMemoryWrites24h: Int
    let recentEvents: [FirewallBlockEvent]
}

struct HubSnapshot: Sendable {
    let online: Bool
    let hostLabel: String
    let firewall: FirewallSummary
    let pendingTickets: [PendingTicket]
}

struct CliOptions: Sendable {
    var runtimePath: String
    var pidFilePath: String
    var cliPath: String?
    var nodePath: String?
    var showVersion = false
    var runSelfTest = false
}

// MARK: - Security & Parsing Helpers

/// Strict loopback guard: refuses to send the local Hub Bearer token to any non-loopback host.
func isLoopbackBaseURL(_ raw: String) -> URL? {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty,
          let components = URLComponents(string: trimmed),
          let scheme = components.scheme?.lowercased(),
          scheme == "http" || scheme == "https",
          let rawHost = components.host?.lowercased(),
          !rawHost.isEmpty
    else {
        return nil
    }
    let normalizedHost = rawHost
        .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
    let allowedHosts: Set<String> = ["127.0.0.1", "localhost", "::1"]
    guard allowedHosts.contains(normalizedHost) else {
        return nil
    }
    return components.url
}

func parseRuntimeJSON(_ data: Data) -> RuntimeConfig? {
    guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let baseUrl = obj["baseUrl"] as? String,
          let token = obj["token"] as? String,
          !token.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
          isLoopbackBaseURL(baseUrl) != nil
    else {
        return nil
    }
    let cleanBase = baseUrl.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    return RuntimeConfig(baseUrl: cleanBase, token: token.trimmingCharacters(in: .whitespacesAndNewlines))
}

func loadRuntimeConfig(from path: String) -> RuntimeConfig? {
    let url = URL(fileURLWithPath: path)
    if let data = try? Data(contentsOf: url), let parsed = parseRuntimeJSON(data) {
        return parsed
    }
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let defaultPaths = ["\(home)/.openveto/runtime.json", "\(home)/.opentiara/runtime.json"]
    if defaultPaths.contains(path) {
        for fallback in defaultPaths where fallback != path {
            if let data = try? Data(contentsOf: URL(fileURLWithPath: fallback)),
               let parsed = parseRuntimeJSON(data) {
                return parsed
            }
        }
    }
    return nil
}

func parseStatusPayload(_ data: Data, hostLabel: String) -> HubSnapshot? {
    guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          (obj["ok"] as? Bool) == true
    else {
        return nil
    }

    var enabled = true
    var mode = "smart"
    var blockCount = 0
    var allowlistCount = 0
    var privacyPiiEvents24h = 0
    var privacyMemoryWrites24h = 0
    var recentEvents: [FirewallBlockEvent] = []

    if let fw = obj["firewall"] as? [String: Any] {
        if let e = fw["enabled"] as? Bool { enabled = e }
        if let m = fw["mode"] as? String, !m.isEmpty { mode = m.lowercased() }
        if let b = fw["blockCount"] as? Int { blockCount = b }
        else if let b = fw["blockCount"] as? NSNumber { blockCount = b.intValue }
        if let a = fw["allowlistCount"] as? Int { allowlistCount = a }
        else if let a = fw["allowlistCount"] as? NSNumber { allowlistCount = a.intValue }
        if let p = fw["privacy"] as? [String: Any] {
            if let pe = p["piiEvents24h"] as? Int { privacyPiiEvents24h = pe }
            else if let pe = p["piiEvents24h"] as? NSNumber { privacyPiiEvents24h = pe.intValue }
            if let mw = p["sensitiveMemoryWrites24h"] as? Int { privacyMemoryWrites24h = mw }
            else if let mw = p["sensitiveMemoryWrites24h"] as? NSNumber { privacyMemoryWrites24h = mw.intValue }
        }

        if let rawEvents = fw["recentEvents"] as? [[String: Any]] {
            for ev in rawEvents.prefix(8) {
                let id = (ev["id"] as? String) ?? ""
                let ruleId = (ev["ruleId"] as? String) ?? "FW-000"
                let agent = (ev["agent"] as? String) ?? "agent"
                let toolName = (ev["toolName"] as? String) ?? "tool"
                let targetSummary = (ev["targetSummary"] as? String) ?? ""
                let reason = (ev["reason"] as? String) ?? "Blocked by OpenVeto"
                let decision = (ev["decision"] as? String) ?? "block"
                recentEvents.append(FirewallBlockEvent(
                    id: id,
                    ruleId: ruleId,
                    agent: agent,
                    toolName: toolName,
                    targetSummary: targetSummary,
                    reason: reason,
                    decision: decision
                ))
            }
        }
    }

    var pending: [PendingTicket] = []
    if let handoffs = obj["handoffs"] as? [[String: Any]] {
        for ticket in handoffs {
            let status = (ticket["status"] as? String) ?? ""
            guard status == "PAUSED_FOR_HUMAN" else { continue }
            let id = (ticket["id"] as? String) ?? ""
            guard !id.isEmpty else { continue }
            pending.append(PendingTicket(
                id: id,
                agent: (ticket["agent"] as? String) ?? "AI Agent",
                action: (ticket["action"] as? String) ?? (ticket["kind"] as? String) ?? "approval",
                summary: (ticket["summary"] as? String) ?? "Human approval required",
                riskLevel: ((ticket["riskLevel"] as? String) ?? "high").uppercased()
            ))
        }
    }

    return HubSnapshot(
        online: true,
        hostLabel: hostLabel,
        firewall: FirewallSummary(
            enabled: enabled,
            mode: mode,
            blockCount: blockCount,
            allowlistCount: allowlistCount,
            privacyPiiEvents24h: privacyPiiEvents24h,
            privacyMemoryWrites24h: privacyMemoryWrites24h,
            recentEvents: recentEvents
        ),
        pendingTickets: pending
    )
}

func truncateText(_ text: String, maxLen: Int) -> String {
    let singleLine = text
        .replacingOccurrences(of: "\r", with: " ")
        .replacingOccurrences(of: "\n", with: " ")
        .trimmingCharacters(in: .whitespacesAndNewlines)
    guard singleLine.count > maxLen else { return singleLine }
    let idx = singleLine.index(singleLine.startIndex, offsetBy: max(0, maxLen - 1))
    return String(singleLine[..<idx]) + "…"
}

func resolveDefaultStateDir(home: String, env: [String: String]) -> String {
    if let vetoHome = env["OPENVETO_HOME"], !vetoHome.isEmpty { return vetoHome }
    if let legacyHome = env["OPENTIARA_HOME"], !legacyHome.isEmpty { return legacyHome }
    let nextDir = "\(home)/.openveto"
    let legacyDir = "\(home)/.opentiara"
    let fm = FileManager.default
    if !fm.fileExists(atPath: nextDir) && fm.fileExists(atPath: legacyDir) {
        return legacyDir
    }
    return nextDir
}

func parseArgs(_ argv: [String]) -> CliOptions {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let env = ProcessInfo.processInfo.environment
    let stateDir = resolveDefaultStateDir(home: home, env: env)
    let envRuntime = env["OPENVETO_RUNTIME_PATH"] ?? env["OPENTIARA_RUNTIME_PATH"]
    var opts = CliOptions(
        runtimePath: (envRuntime?.isEmpty == false ? envRuntime! : "\(stateDir)/runtime.json"),
        pidFilePath: "\(stateDir)/menubar.pid",
        cliPath: nil,
        nodePath: nil
    )

    var i = 1
    while i < argv.count {
        let arg = argv[i]
        switch arg {
        case "--version", "-v":
            opts.showVersion = true
        case "--self-test":
            opts.runSelfTest = true
        case "--runtime":
            if i + 1 < argv.count { opts.runtimePath = argv[i + 1]; i += 1 }
        case "--pid-file":
            if i + 1 < argv.count { opts.pidFilePath = argv[i + 1]; i += 1 }
        case "--cli":
            if i + 1 < argv.count { opts.cliPath = argv[i + 1]; i += 1 }
        case "--node":
            if i + 1 < argv.count { opts.nodePath = argv[i + 1]; i += 1 }
        default:
            break
        }
        i += 1
    }
    return opts
}

func runSelfTest() -> Int32 {
    let validCases = [
        "http://127.0.0.1:7742",
        "http://localhost:7742",
        "http://[::1]:7742",
        "https://127.0.0.1:8443",
    ]
    let invalidCases = [
        "https://evil.example",
        "http://192.168.1.5:7742",
        "ftp://127.0.0.1:7742",
        "http://127.0.0.1.evil.example:7742",
        "",
    ]

    for url in validCases {
        guard isLoopbackBaseURL(url) != nil else {
            fputs("{\"ok\":false,\"error\":\"rejected_valid_loopback\",\"url\":\"\(url)\"}\n", stderr)
            return 1
        }
    }
    for url in invalidCases {
        guard isLoopbackBaseURL(url) == nil else {
            fputs("{\"ok\":false,\"error\":\"accepted_non_loopback\",\"url\":\"\(url)\"}\n", stderr)
            return 1
        }
    }

    let sampleRuntime = #"{"baseUrl":"http://127.0.0.1:7742","token":"test-loopback-token"}"#.data(using: .utf8)!
    guard let parsed = parseRuntimeJSON(sampleRuntime), parsed.baseUrl == "http://127.0.0.1:7742" else {
        fputs("{\"ok\":false,\"error\":\"runtime_parse_failed\"}\n", stderr)
        return 1
    }

    let badRuntime = #"{"baseUrl":"https://evil.example","token":"blocked-token"}"#.data(using: .utf8)!
    guard parseRuntimeJSON(badRuntime) == nil else {
        fputs("{\"ok\":false,\"error\":\"runtime_loopback_guard_failed\"}\n", stderr)
        return 1
    }

    let sampleStatus = #"""
    {"ok":true,"handoffs":[{"id":"t1","status":"PAUSED_FOR_HUMAN","agent":"claude-code","action":"deploy","summary":"Ship prod","riskLevel":"high"}],"firewall":{"enabled":true,"mode":"strict","blockCount":3,"allowlistCount":1,"recentEvents":[{"id":"fw_1","ruleId":"SF-001","agent":"codex","toolName":"shell","targetSummary":"~/.env","reason":"Secret read","decision":"block"}]}}
    """#.data(using: .utf8)!
    guard let snap = parseStatusPayload(sampleStatus, hostLabel: "127.0.0.1:7742"),
          snap.online,
          snap.firewall.mode == "strict",
          snap.firewall.blockCount == 3,
          snap.pendingTickets.count == 1,
          snap.firewall.recentEvents.count == 1
    else {
        fputs("{\"ok\":false,\"error\":\"status_parse_failed\"}\n", stderr)
        return 1
    }

    print("{\"ok\":true,\"loopbackGuard\":\"verified\"}")
    return 0
}

// MARK: - Menu Bar Controller

@MainActor
final class MenuBarController: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let options: CliOptions
    private let session: URLSession
    private var statusItem: NSStatusItem!
    private let menu = NSMenu()
    private var pollTimer: Timer?
    private var isFetching = false
    private var sigTermSource: DispatchSourceSignal?
    private var sigIntSource: DispatchSourceSignal?

    private var snapshot = HubSnapshot(
        online: false,
        hostLabel: "127.0.0.1:7742",
        firewall: FirewallSummary(
            enabled: true,
            mode: "smart",
            blockCount: 0,
            allowlistCount: 0,
            privacyPiiEvents24h: 0,
            privacyMemoryWrites24h: 0,
            recentEvents: []
        ),
        pendingTickets: []
    )

    init(options: CliOptions) {
        self.options = options
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 1.5
        cfg.timeoutIntervalForResource = 2.0
        cfg.httpCookieStorage = nil
        cfg.urlCache = nil
        self.session = URLSession(configuration: cfg)
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Ensure single instance for this bundle ID when launched as an .app bundle.
        if let myBundleId = Bundle.main.bundleIdentifier, myBundleId == appBundleID {
            let myPid = ProcessInfo.processInfo.processIdentifier
            let others = NSRunningApplication.runningApplications(withBundleIdentifier: appBundleID)
                .filter { $0.processIdentifier != myPid }
            if !others.isEmpty {
                NSApplication.shared.terminate(nil)
                return
            }
        }

        writePidFile()
        installSignalHandlers()

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        menu.delegate = self
        menu.autoenablesItems = false
        statusItem.menu = menu

        renderStatusBarBadge()
        rebuildMenu()
        refreshStatus()

        let timer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.refreshStatus()
            }
        }
        timer.tolerance = 0.25
        pollTimer = timer
    }

    func applicationWillTerminate(_ notification: Notification) {
        pollTimer?.invalidate()
        pollTimer = nil
        removePidFile()
    }

    func menuWillOpen(_ menu: NSMenu) {
        refreshStatus()
        rebuildMenu()
    }

    // MARK: - PID & Signal Management

    private func writePidFile() {
        let pidURL = URL(fileURLWithPath: options.pidFilePath)
        let dirURL = pidURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(
            at: dirURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let payload = "\(ProcessInfo.processInfo.processIdentifier)\n"
        if let data = payload.data(using: .utf8) {
            FileManager.default.createFile(
                atPath: pidURL.path,
                contents: data,
                attributes: [.posixPermissions: 0o600]
            )
        }
    }

    private func removePidFile() {
        let pidPath = options.pidFilePath
        guard let raw = try? String(contentsOfFile: pidPath, encoding: .utf8),
              let recordedPid = Int32(raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              recordedPid == ProcessInfo.processInfo.processIdentifier
        else {
            return
        }
        try? FileManager.default.removeItem(atPath: pidPath)
    }

    private func installSignalHandlers() {
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)

        let termSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
        termSource.setEventHandler { [weak self] in
            self?.removePidFile()
            NSApplication.shared.terminate(nil)
        }
        termSource.resume()
        sigTermSource = termSource

        let intSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
        intSource.setEventHandler { [weak self] in
            self?.removePidFile()
            NSApplication.shared.terminate(nil)
        }
        intSource.resume()
        sigIntSource = intSource
    }

    // MARK: - Hub Communication (Loopback Only)

    private func makeLoopbackRequest(
        config: RuntimeConfig,
        method: String,
        path: String,
        body: [String: Any]? = nil
    ) -> URLRequest? {
        guard let base = isLoopbackBaseURL(config.baseUrl),
              let url = URL(string: path, relativeTo: base)?.absoluteURL
        else {
            return nil
        }
        var req = URLRequest(url: url, timeoutInterval: 2.0)
        req.httpMethod = method
        req.setValue("Bearer \(config.token)", forHTTPHeaderField: "Authorization")
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        }
        return req
    }

    private func hostPortLabel(from baseUrl: String) -> String {
        guard let comp = URLComponents(string: baseUrl), let host = comp.host else {
            return "127.0.0.1:7742"
        }
        if let port = comp.port {
            return "\(host):\(port)"
        }
        return host
    }

    private func refreshStatus() {
        guard !isFetching else { return }
        guard let config = loadRuntimeConfig(from: options.runtimePath),
              let req = makeLoopbackRequest(config: config, method: "GET", path: "/api/status?light=1")
        else {
            if snapshot.online {
                snapshot = HubSnapshot(
                    online: false,
                    hostLabel: snapshot.hostLabel,
                    firewall: snapshot.firewall,
                    pendingTickets: []
                )
                renderStatusBarBadge()
                rebuildMenu()
            }
            return
        }

        let hostLabel = hostPortLabel(from: config.baseUrl)
        isFetching = true

        session.dataTask(with: req) { [weak self] data, response, error in
            let nextSnapshot: HubSnapshot
            if error == nil,
               let http = response as? HTTPURLResponse,
               http.statusCode == 200,
               let data,
               let parsed = parseStatusPayload(data, hostLabel: hostLabel)
            {
                nextSnapshot = parsed
            } else {
                nextSnapshot = HubSnapshot(
                    online: false,
                    hostLabel: hostLabel,
                    firewall: FirewallSummary(enabled: true, mode: "smart", blockCount: 0, allowlistCount: 0, privacyPiiEvents24h: 0, privacyMemoryWrites24h: 0, recentEvents: []),
                    pendingTickets: []
                )
            }

            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.isFetching = false
                self.snapshot = nextSnapshot
                self.renderStatusBarBadge()
                if self.menu.highlightedItem == nil {
                    self.rebuildMenu()
                }
            }
        }.resume()
    }

    private func postHubJSON(
        path: String,
        body: [String: Any],
        completion: (@Sendable (Int, Data?) -> Void)? = nil
    ) {
        guard let config = loadRuntimeConfig(from: options.runtimePath),
              let req = makeLoopbackRequest(config: config, method: "POST", path: path, body: body)
        else {
            completion?(0, nil)
            return
        }

        session.dataTask(with: req) { [weak self] data, response, _ in
            let code = (response as? HTTPURLResponse)?.statusCode ?? 0
            completion?(code, data)
            DispatchQueue.main.async { [weak self] in
                self?.refreshStatus()
            }
        }.resume()
    }

    private func openConsole(view: String? = nil, ticketId: String? = nil) {
        var payload: [String: Any] = [:]
        if let ticketId, !ticketId.isEmpty {
            payload["ticketId"] = ticketId
        } else if let view, !view.isEmpty {
            payload["view"] = view
        }

        postHubJSON(path: "/api/auth/local-link", body: payload) { code, data in
            guard code == 200,
                  let data,
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let urlStr = obj["url"] as? String,
                  let targetUrl = isLoopbackBaseURL(urlStr)
            else {
                return
            }
            DispatchQueue.main.async {
                NSWorkspace.shared.open(targetUrl)
            }
        }
    }

    // MARK: - Rendering

    private lazy var cachedBrandBaseImage: NSImage? = {
        if let url = Bundle.main.url(forResource: "openveto-icon", withExtension: "png")
            ?? Bundle.main.url(forResource: "opentiara-icon", withExtension: "png"),
           let img = NSImage(contentsOf: url) {
            return img
        }
        let execURL = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
        let contentsDir = execURL.deletingLastPathComponent().deletingLastPathComponent()
        let pngURL = contentsDir.appendingPathComponent("Resources/openveto-icon.png")
        if FileManager.default.fileExists(atPath: pngURL.path),
           let img = NSImage(contentsOf: pngURL) {
            return img
        }
        if let url = Bundle.main.url(forResource: "opentiara", withExtension: "icns"),
           let img = NSImage(contentsOf: url) {
            return img
        }
        let icnsURL = contentsDir.appendingPathComponent("Resources/opentiara.icns")
        if FileManager.default.fileExists(atPath: icnsURL.path),
           let img = NSImage(contentsOf: icnsURL) {
            return img
        }
        return nil
    }()

    private func makeBrandBadgeImage(size: CGFloat, statusDot: NSColor?, dimmed: Bool = false) -> NSImage? {
        guard let base = cachedBrandBaseImage else { return nil }
        let badgeSize = NSSize(width: size, height: size)
        let rendered = NSImage(size: badgeSize, flipped: false) { rect in
            NSGraphicsContext.current?.imageInterpolation = .high
            let insetRect = rect.insetBy(dx: 0.5, dy: 0.5)
            let clipPath = NSBezierPath(roundedRect: insetRect, xRadius: size * 0.26, yRadius: size * 0.26)
            NSGraphicsContext.saveGraphicsState()
            clipPath.addClip()

            let srcSize = base.size
            let srcRect = NSRect(origin: .zero, size: srcSize)
            base.draw(
                in: insetRect,
                from: srcRect,
                operation: .sourceOver,
                fraction: dimmed ? 0.55 : 1.0
            )
            NSGraphicsContext.restoreGraphicsState()

            NSColor.white.withAlphaComponent(dimmed ? 0.14 : 0.26).setStroke()
            clipPath.lineWidth = 0.75
            clipPath.stroke()

            if let dotColor = statusDot {
                let dotDiameter: CGFloat = max(5.2, size * 0.30)
                let dotRect = NSRect(
                    x: rect.maxX - dotDiameter - 0.3,
                    y: rect.minY + 0.3,
                    width: dotDiameter,
                    height: dotDiameter
                )
                let haloPath = NSBezierPath(ovalIn: dotRect.insetBy(dx: -0.9, dy: -0.9))
                NSColor.black.withAlphaComponent(0.78).setFill()
                haloPath.fill()

                let dotPath = NSBezierPath(ovalIn: dotRect)
                dotColor.setFill()
                dotPath.fill()
            }
            return true
        }
        rendered.isTemplate = false
        return rendered
    }

    private func statusSymbol(name: String, tint: NSColor?) -> NSImage? {
        guard let img = NSImage(systemSymbolName: name, accessibilityDescription: "OpenVeto Shield") else {
            return nil
        }
        if let tint {
            let config = NSImage.SymbolConfiguration(paletteColors: [tint])
            if let tinted = img.withSymbolConfiguration(config) {
                tinted.isTemplate = false
                return tinted
            }
        }
        img.isTemplate = true
        return img
    }

    private func menuIcon(_ symbolName: String, tint: NSColor? = nil) -> NSImage? {
        guard let base = NSImage(systemSymbolName: symbolName, accessibilityDescription: nil) else {
            return nil
        }
        let sizeCfg = NSImage.SymbolConfiguration(pointSize: 13, weight: .medium)
        if let tint {
            let paletteCfg = NSImage.SymbolConfiguration(paletteColors: [tint])
            if let img = base.withSymbolConfiguration(sizeCfg.applying(paletteCfg)) {
                img.isTemplate = false
                return img
            }
        }
        if let img = base.withSymbolConfiguration(sizeCfg) {
            img.isTemplate = true
            return img
        }
        base.isTemplate = true
        return base
    }

    private func renderStatusBarBadge() {
        guard let button = statusItem.button else { return }
        button.imagePosition = .imageLeading

        if !snapshot.pendingTickets.isEmpty {
            if let brand = makeBrandBadgeImage(size: 19, statusDot: .systemOrange, dimmed: false) {
                button.image = brand
                button.title = " \(snapshot.pendingTickets.count)"
            } else if let icon = statusSymbol(name: "exclamationmark.shield.fill", tint: .systemOrange) {
                button.image = icon
                button.title = " \(snapshot.pendingTickets.count)"
            } else {
                button.image = nil
                button.title = "⚠ \(snapshot.pendingTickets.count)"
            }
            button.toolTip = "OpenVeto: \(snapshot.pendingTickets.count) approval(s) waiting for you"
            return
        }

        if !snapshot.online {
            if let brand = makeBrandBadgeImage(size: 19, statusDot: .systemGray, dimmed: true) {
                button.image = brand
                button.title = " OFF"
            } else if let icon = statusSymbol(name: "xmark.shield", tint: nil) {
                button.image = icon
                button.title = " OFF"
            } else {
                button.image = nil
                button.title = "OFF"
            }
            button.toolTip = "OpenVeto Hub offline — click to start"
            return
        }

        if !snapshot.firewall.enabled {
            if let brand = makeBrandBadgeImage(size: 19, statusDot: .systemYellow, dimmed: true) {
                button.image = brand
                button.title = " PAUSED"
            } else if let icon = statusSymbol(name: "shield.slash", tint: nil) {
                button.image = icon
                button.title = " PAUSED"
            } else {
                button.image = nil
                button.title = "PAUSED"
            }
            button.toolTip = "OpenVeto Shield is PAUSED"
            return
        }

        let count = snapshot.firewall.blockCount
        if let brand = makeBrandBadgeImage(size: 19, statusDot: .systemGreen, dimmed: false) {
            button.image = brand
            button.title = count > 0 ? " \(count)" : ""
        } else if let icon = statusSymbol(name: "shield.lefthalf.filled", tint: nil) {
            button.image = icon
            button.title = count > 0 ? " \(count)" : ""
        } else {
            button.image = nil
            button.title = count > 0 ? "🛡 \(count)" : "🛡"
        }
        button.toolTip = "OpenVeto Shield ACTIVE (\(snapshot.firewall.mode.uppercased())) · \(count) threat(s) blocked"
    }

    private func addDisabledInfo(_ title: String, icon: NSImage? = nil, to targetMenu: NSMenu = NSMenu()) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        item.isEnabled = false
        item.image = icon
        targetMenu.addItem(item)
        return item
    }

    private func rebuildMenu() {
        menu.removeAllItems()

        // 1. Branded Status Header (strictly one icon per row — never SF Symbol/logo + emoji together)
        if snapshot.online {
            let stateText = snapshot.firewall.enabled ? "Active" : "PAUSED"
            let headerLogo = makeBrandBadgeImage(
                size: 20,
                statusDot: snapshot.firewall.enabled ? .systemGreen : .systemYellow,
                dimmed: !snapshot.firewall.enabled
            )
            _ = addDisabledInfo(
                "OpenVeto Shield · \(snapshot.firewall.mode.uppercased()) (\(stateText))",
                icon: headerLogo,
                to: menu
            )
            _ = addDisabledInfo(
                "Blocked: \(snapshot.firewall.blockCount)  ·  Pending: \(snapshot.pendingTickets.count)  ·  \(snapshot.hostLabel)",
                to: menu
            )
        } else {
            let offlineLogo = makeBrandBadgeImage(size: 20, statusDot: .systemGray, dimmed: true)
            _ = addDisabledInfo("OpenVeto Hub Offline", icon: offlineLogo, to: menu)
            _ = addDisabledInfo(
                options.cliPath != nil && options.nodePath != nil
                    ? "Click \"Start OpenVeto Hub\" below"
                    : "Run: npx -y openveto start",
                to: menu
            )
        }

        menu.addItem(.separator())

        // 2. Pending Approvals (only when waiting)
        if !snapshot.pendingTickets.isEmpty {
            _ = addDisabledInfo(
                "Action Approval Required (\(snapshot.pendingTickets.count))",
                icon: menuIcon("exclamationmark.triangle.fill", tint: .systemOrange),
                to: menu
            )
            for ticket in snapshot.pendingTickets.prefix(5) {
                let riskTint: NSColor = ticket.riskLevel == "CRITICAL" ? .systemRed : .systemOrange
                let title = truncateText("\(ticket.agent) · \(ticket.action) [\(ticket.riskLevel)]", maxLen: 50)
                let parent = NSMenuItem(title: title, action: nil, keyEquivalent: "")
                parent.image = menuIcon("hand.raised.circle.fill", tint: riskTint)
                let sub = NSMenu()

                if !ticket.summary.isEmpty {
                    _ = addDisabledInfo(
                        truncateText(ticket.summary, maxLen: 58),
                        icon: menuIcon("text.alignleft"),
                        to: sub
                    )
                    sub.addItem(.separator())
                }

                let approveItem = NSMenuItem(title: "Approve Once", action: #selector(handleApproveTicket(_:)), keyEquivalent: "")
                approveItem.target = self
                approveItem.representedObject = ticket.id
                approveItem.image = menuIcon("checkmark.circle.fill", tint: .systemGreen)
                sub.addItem(approveItem)

                let rejectItem = NSMenuItem(title: "Block / Reject", action: #selector(handleRejectTicket(_:)), keyEquivalent: "")
                rejectItem.target = self
                rejectItem.representedObject = ticket.id
                rejectItem.image = menuIcon("xmark.octagon.fill", tint: .systemRed)
                sub.addItem(rejectItem)

                sub.addItem(.separator())

                let openItem = NSMenuItem(title: "Open in Desktop Console", action: #selector(handleOpenTicket(_:)), keyEquivalent: "")
                openItem.target = self
                openItem.representedObject = ticket.id
                openItem.image = menuIcon("macwindow")
                sub.addItem(openItem)

                parent.submenu = sub
                menu.addItem(parent)
            }
            menu.addItem(.separator())
        }

        // 3. Primary Actions
        if snapshot.online {
            let consoleItem = NSMenuItem(title: "Open Desktop Console", action: #selector(handleOpenConsole), keyEquivalent: "o")
            consoleItem.target = self
            consoleItem.image = menuIcon("macwindow")
            menu.addItem(consoleItem)

            let fwItem = NSMenuItem(title: "Open Firewall Activity", action: #selector(handleOpenFirewall), keyEquivalent: "")
            fwItem.target = self
            fwItem.image = menuIcon("shield.lefthalf.filled")
            menu.addItem(fwItem)

            let receiptTitle = "Privacy Receipt (\(snapshot.firewall.privacyPiiEvents24h) PII · \(snapshot.firewall.privacyMemoryWrites24h) memory)"
            let receiptItem = NSMenuItem(title: receiptTitle, action: #selector(handleOpenConsole), keyEquivalent: "")
            receiptItem.target = self
            receiptItem.image = menuIcon("doc.text.magnifyingglass")
            menu.addItem(receiptItem)

            let toggleTitle = snapshot.firewall.enabled ? "Pause Shield" : "Resume Shield"
            let toggleItem = NSMenuItem(title: toggleTitle, action: #selector(handleToggleShield), keyEquivalent: "")
            toggleItem.target = self
            toggleItem.image = menuIcon(snapshot.firewall.enabled ? "pause.circle" : "play.circle.fill")
            menu.addItem(toggleItem)

            // 4. Firewall Mode Submenu (uses native checkmark .state only, no stacked icon + emoji)
            let modeRoot = NSMenuItem(title: "Mode: \(snapshot.firewall.mode.uppercased())", action: nil, keyEquivalent: "")
            modeRoot.image = menuIcon("slider.horizontal.3")
            let modeSub = NSMenu()
            let modes: [(String, String)] = [
                ("smart", "SMART (Recommended — Auto-Block + Approval)"),
                ("strict", "STRICT (Zero-Trust Hard Block)"),
                ("audit", "AUDIT (Observe & Log Only)"),
            ]
            for (value, label) in modes {
                let item = NSMenuItem(title: label, action: #selector(handleSetMode(_:)), keyEquivalent: "")
                item.target = self
                item.representedObject = value
                item.state = (snapshot.firewall.mode == value) ? .on : .off
                modeSub.addItem(item)
            }
            modeRoot.submenu = modeSub
            menu.addItem(modeRoot)

            menu.addItem(.separator())

            // 5. Recent Firewall Blocks
            _ = addDisabledInfo(
                "Recent Threats Blocked (\(snapshot.firewall.blockCount) total)",
                icon: menuIcon("bolt.shield"),
                to: menu
            )
            if snapshot.firewall.recentEvents.isEmpty {
                _ = addDisabledInfo(
                    "Clean — No malicious actions detected",
                    icon: menuIcon("checkmark.circle", tint: .systemGreen),
                    to: menu
                )
            } else {
                for ev in snapshot.firewall.recentEvents.prefix(5) {
                    let detail = ev.targetSummary.isEmpty ? ev.reason : ev.targetSummary
                    let label = truncateText("[\(ev.ruleId)] \(ev.agent) · \(detail)", maxLen: 54)
                    let item = NSMenuItem(title: label, action: #selector(handleOpenFirewall), keyEquivalent: "")
                    item.target = self
                    item.image = ev.decision == "require_approval"
                        ? menuIcon("hand.raised.fill", tint: .systemOrange)
                        : menuIcon("nosign", tint: .systemRed)
                    item.toolTip = "\(ev.ruleId): \(ev.reason)"
                    menu.addItem(item)
                }
            }

            menu.addItem(.separator())

            let simItem = NSMenuItem(title: "Run Red-Team Self-Test", action: #selector(handleRunSelfTest), keyEquivalent: "")
            simItem.target = self
            simItem.image = menuIcon("checkmark.shield")
            menu.addItem(simItem)
        } else if options.cliPath != nil && options.nodePath != nil {
            let startItem = NSMenuItem(title: "Start OpenVeto Hub", action: #selector(handleStartHub), keyEquivalent: "")
            startItem.target = self
            startItem.image = menuIcon("power.circle.fill", tint: .systemGreen)
            menu.addItem(startItem)
            menu.addItem(.separator())
        }

        let quitItem = NSMenuItem(title: "Quit Menu Bar", action: #selector(handleQuit), keyEquivalent: "q")
        quitItem.target = self
        quitItem.image = menuIcon("power")
        menu.addItem(quitItem)
    }

    // MARK: - Actions

    @objc private func handleOpenConsole() {
        openConsole(view: "live")
    }

    @objc private func handleOpenFirewall() {
        openConsole(view: "firewall")
    }

    @objc private func handleOpenTicket(_ sender: NSMenuItem) {
        guard let ticketId = sender.representedObject as? String else { return }
        openConsole(ticketId: ticketId)
    }

    @objc private func handleApproveTicket(_ sender: NSMenuItem) {
        guard let ticketId = sender.representedObject as? String else { return }
        let encoded = ticketId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? ticketId
        postHubJSON(path: "/api/handoffs/\(encoded)/approve", body: [:]) { [weak self] code, _ in
            if code == 400 || code == 403 {
                DispatchQueue.main.async { [weak self] in
                    self?.openConsole(ticketId: ticketId)
                }
            }
        }
    }

    @objc private func handleRejectTicket(_ sender: NSMenuItem) {
        guard let ticketId = sender.representedObject as? String else { return }
        let encoded = ticketId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? ticketId
        postHubJSON(
            path: "/api/handoffs/\(encoded)/reject",
            body: ["reason": "Blocked from macOS Menu Bar"]
        )
    }

    @objc private func handleToggleShield() {
        let nextEnabled = !snapshot.firewall.enabled
        postHubJSON(path: "/api/firewall/allow", body: ["enabled": nextEnabled])
    }

    @objc private func handleSetMode(_ sender: NSMenuItem) {
        guard let mode = sender.representedObject as? String else { return }
        postHubJSON(path: "/api/firewall/allow", body: ["mode": mode])
    }

    @objc private func handleRunSelfTest() {
        postHubJSON(path: "/api/firewall/simulate", body: ["scenarioId": "all"]) { [weak self] code, _ in
            if code == 200 {
                DispatchQueue.main.async { [weak self] in
                    self?.openConsole(view: "firewall")
                }
            }
        }
    }

    @objc private func handleStartHub() {
        guard let nodePath = options.nodePath, let cliPath = options.cliPath else { return }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: nodePath)
        proc.arguments = [cliPath, "start", "--persistent-pair", "--no-qr"]
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        try? proc.run()

        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            self?.refreshStatus()
        }
    }

    @objc private func handleQuit() {
        removePidFile()
        NSApplication.shared.terminate(nil)
    }
}

// MARK: - Entrypoint

let cliOptions = parseArgs(CommandLine.arguments)
if cliOptions.showVersion {
    print(appVersion)
    exit(0)
}
if cliOptions.runSelfTest {
    exit(runSelfTest())
}

MainActor.assumeIsolated {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let controller = MenuBarController(options: cliOptions)
    app.delegate = controller
    app.run()
}
