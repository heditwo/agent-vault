import ActivityKit
import Foundation

/// A Live Activity for one request. The broker starts it with a push. Its state holds only the
/// encrypted request, and the widget opens it to draw the card. The widget shows only a state
/// that the paired broker signed, or that this app made.
public struct RequestAttributes: ActivityAttributes {
    public struct ContentState: Codable, Hashable {
        public var e: String
        public init(e: String) { self.e = e }

        public var message: PushMessage? { PushCrypto.authentic(e, kind: .liveactivity) }
    }

    public init() {}
}

/// The Live Activity's buttons open the app. Approve asks for Face ID there, and Deny does not.
/// A button with an App Intent needs metadata that only Xcode on a Mac makes, so iOS ignores it
/// in a build from xtool.
public enum Links {
    public enum Action: String { case approve, deny }

    public static func approve(_ id: String) -> URL { url(.approve, id) }
    public static func deny(_ id: String) -> URL { url(.deny, id) }

    private static func url(_ action: Action, _ id: String) -> URL {
        URL(string: "agentvault://\(action.rawValue)/\(id)")!
    }

    public static func parse(_ url: URL) -> (Action, String)? {
        guard url.scheme == "agentvault", let action = url.host.flatMap(Action.init(rawValue:)) else { return nil }
        let id = url.lastPathComponent
        return id.isEmpty || id == "/" ? nil : (action, id)
    }
}

/// The app sets this when it starts. iOS runs a Live Activity intent in the app's process.
public enum IntentBridge {
    @MainActor public static var deny: ((String) async -> Bool)?
}
