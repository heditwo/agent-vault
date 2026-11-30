import ActivityKit
import Foundation
import LocalAuthentication
import Observation
import Shared
import SwiftUI
import UIKit
import UserNotifications

enum Page { case requests, history, settings }

@MainActor
@Observable
final class Model {
    static let shared = Model()

    private(set) var snap = Snapshot.initial
    /// When each open request expires. The broker sends seconds left, so the first answer for a
    /// request sets the time.
    private(set) var deadlines: [String: Date] = [:]
    /// A request that the person opened from a notification or a Live Activity.
    var focused: String?
    var page = Page.requests
    /// Settings' "Unlock…" opens the Requests page with the password field ready.
    var focusPassword = false
    var confirmForget = false
    private var core: Core?
    private var apnsToken: String?
    private var startToken: String?

    #if DEBUG
    private let environment = "sandbox"
    #else
    private let environment = "production"
    #endif

    private init() {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("agent-vault", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        // The device key is in this folder. Before the first unlock, the phone cannot read it.
        try? FileManager.default.setAttributes([.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication], ofItemAtPath: dir.path)
        core = Core(directory: dir, deviceName: UIDevice.current.name) { [weak self] snap in
            Task { @MainActor in self?.apply(snap) }
        }
        IntentBridge.deny = { [weak self] id in await self?.denyFromLockScreen(id) ?? false }
        watchActivities()
    }

    private func apply(_ new: Snapshot) {
        let now = Date()
        let open = Set(new.items.map(\.id))
        deadlines = deadlines.filter { open.contains($0.key) }
        for item in new.items where deadlines[item.id] == nil {
            deadlines[item.id] = now.addingTimeInterval(TimeInterval(item.expiresIn))
        }
        snap = new
        if new.link == "connected" { endFinishedActivities(open: open) }
    }

    func isBusy(_ kind: String, _ id: String? = nil) -> Bool {
        snap.busy?.kind == kind && (id == nil || snap.busy?.id == id)
    }

    private var backgroundSince: Date?

    /// iOS closes the connection soon after the app leaves the screen. Back on the screen, the
    /// app connects again at once instead of waiting for the old connection to fail.
    func phaseChanged(to phase: ScenePhase) {
        switch phase {
        case .background:
            backgroundSince = Date()
        case .active:
            if let since = backgroundSince, Date().timeIntervalSince(since) > 5 {
                core?.send(["op": "reconnect"])
            }
            backgroundSince = nil
        default:
            break
        }
    }

    func pair(_ ticket: String) { core?.send(["op": "pair", "ticket": ticket]) }
    func unpair() { core?.send(["op": "unpair"]) }
    func deny(_ id: String) {
        core?.send(["op": "deny", "id": id])
        finishActivity(id, status: "denied")
    }
    func loadHistory() { core?.send(["op": "load_history"]) }
    func lock() { core?.send(["op": "lock"]) }
    func dismissNotice() { core?.send(["op": "dismiss_notice"]) }
    func unlock(_ password: String) { core?.send(["op": "unlock", "password": password]) }

    /// Face ID, or the passcode, before each approval: a phone that is open in someone else's
    /// hand must not approve.
    func approve(_ id: String) async {
        let words = snap.items.first { $0.id == id }.map { Words(item: $0) }
        let context = LAContext()
        let reason = words?.title ?? "Approve"
        guard (try? await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)) == true else { return }
        core?.send(["op": "approve", "id": id])
        finishActivity(id, status: "approved")
    }

    /// From a notification or a Live Activity: waits for the connection and the request, then
    /// asks for Face ID.
    func approveWhenReady(_ id: String) async {
        focused = id
        page = .requests
        guard await waitFor({ $0.items.contains { $0.id == id } }, seconds: 20) else { return }
        await approve(id)
        focused = nil
    }

    /// The Deny button on the lock screen. iOS starts the app in the background for it, and
    /// gives it some seconds.
    func denyFromLockScreen(_ id: String) async -> Bool {
        guard await waitFor({ $0.link == "connected" && $0.vault != "unknown" }, seconds: 20) else { return false }
        guard snap.items.contains(where: { $0.id == id }) else {
            finishActivity(id, status: "expired")
            return false
        }
        deny(id)
        return await waitFor({ snap in !snap.items.contains { $0.id == id } }, seconds: 10)
    }

    private func waitFor(_ ready: (Snapshot) -> Bool, seconds: Double) async -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        while Date() < deadline {
            if ready(snap) { return true }
            try? await Task.sleep(for: .milliseconds(150))
        }
        return ready(snap)
    }

    // MARK: Push

    func setAPNsToken(_ token: Data) {
        apnsToken = token.map { String(format: "%02x", $0) }.joined()
        registerPush()
    }

    private func registerPush() {
        guard let key = PushKey.publicKeyBase64, apnsToken != nil || startToken != nil else { return }
        var push: [String: String] = ["environment": environment, "public_key": key]
        push["token"] = apnsToken
        push["start_token"] = startToken
        core?.sendJSON(["op": "register_push", "push": push])
    }

    private func watchActivities() {
        if #available(iOS 17.2, *) {
            Task {
                for await data in Activity<RequestAttributes>.pushToStartTokenUpdates {
                    startToken = data.map { String(format: "%02x", $0) }.joined()
                    registerPush()
                }
            }
        }
        Task {
            for await activity in Activity<RequestAttributes>.activityUpdates {
                Task { await self.follow(activity) }
            }
        }
        for activity in Activity<RequestAttributes>.activities {
            Task { await follow(activity) }
        }
    }

    /// Gives the broker the token of each Live Activity, so it can show the answer and end it.
    private func follow(_ activity: Activity<RequestAttributes>) async {
        guard let id = activity.content.state.message?.id else { return }
        for await data in activity.pushTokenUpdates {
            let token = data.map { String(format: "%02x", $0) }.joined()
            core?.sendJSON(["op": "register_activity", "id": id, "token": token])
        }
    }

    /// Shows the answer at once on this phone. The broker also ends it with a push.
    private func finishActivity(_ id: String, status: String) {
        for activity in Activity<RequestAttributes>.activities {
            guard var message = activity.content.state.message, message.id == id else { continue }
            message.status = status
            message.by = ""
            guard let sealed = PushCrypto.sealForSelf(message) else { continue }
            Task {
                await activity.end(.init(state: .init(e: sealed), staleDate: nil), dismissalPolicy: .after(.now + 5))
            }
        }
    }

    /// Ends the Live Activities whose request expired. The broker ends the answered ones with a
    /// push. The list of open requests is not a sign of an answer: it is empty for a moment after
    /// each new connection, and a request that just came in may not be in it yet.
    private func endFinishedActivities(open: Set<String>) {
        for activity in Activity<RequestAttributes>.activities {
            guard let message = activity.content.state.message, message.status == "open" else { continue }
            if message.expiresDate < .now, !open.contains(message.id) {
                finishActivity(message.id, status: "expired")
            }
        }
    }
}
