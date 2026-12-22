#if canImport(SwiftUI) && os(iOS)
import OpenTiaraCore
import SwiftUI

/// Optional thin SwiftUI companion for iOS Live Activities & Dynamic Island countdowns.
/// Default iPhone users can open Pocket Inbox directly in Safari PWA without installing this app.
@main
public struct PocketInboxCompanionApp: App {
    public init() {}

    public var body: some Scene {
        WindowGroup {
            CompanionHomeView()
        }
    }
}

struct CompanionHomeView: View {
    @State private var hubURLText: String = ""
    @State private var pairTokenText: String = ""
    @State private var statusMessage: String = "Pair via HTTPS (Cloudflare Tunnel or Tailscale Serve)."

    var body: some View {
        NavigationView {
            Form {
                Section(header: Text("Paired OpenTiara Hub (HTTPS / Tailscale)")) {
                    TextField("https://your-hub.trycloudflare.com", text: $hubURLText)
                        .autocapitalization(.none)
                        .disableAutocorrection(true)
                    SecureField("Pairing Token", text: $pairTokenText)
                    Button("Save to iOS Keychain") {
                        do {
                            let cfg = try PairingConfig(hubURLString: hubURLText, token: pairTokenText)
                            try KeychainTokenStore.save(cfg)
                            statusMessage = "Paired securely in iOS Keychain (0 B in UserDefaults)."
                            pairTokenText = ""
                        } catch {
                            statusMessage = error.localizedDescription
                        }
                    }
                }
                Section(header: Text("Status")) {
                    Text(statusMessage)
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            }
            .navigationTitle("OpenTiara Companion")
        }
    }
}
#endif
