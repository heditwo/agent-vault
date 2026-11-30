import AppIntents
import Shared

/// Deny on the Live Activity, without opening the app. Xcode builds it into the app and the
/// widget, and makes the metadata that iOS needs to run it (`Metadata.appintents`). A build from
/// xtool on Linux has no such metadata, so it uses a link that opens the app.
struct DenyIntent: LiveActivityIntent {
    static var title: LocalizedStringResource = "Deny"
    static var isDiscoverable = false

    @Parameter(title: "Request")
    var id: String

    init() {}
    init(id: String) { self.id = id }

    /// iOS runs it in the app's process, so the app's connection answers.
    @MainActor
    func perform() async throws -> some IntentResult {
        _ = await IntentBridge.deny?(id)
        return .result()
    }
}
