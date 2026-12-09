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
    /// True for a short time after the list of requests changed: a card can move under the
    /// finger, so the Approve buttons do nothing.
    private(set) var settling = false
    /// Face ID shows its sheet: the app is inactive, but the request stays on the screen.
    private(set) var authenticating = false
    private var settleTask: Task<Void, Never>?
    private var core: Core?
    private let dir: URL
    private var apnsToken: String?
    private var startToken: String?

    #if DEBUG
    private let environment = "sandbox"
    #else
    private let environment = "production"
    #endif

    private init() {
        var dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("agent-vault", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        // The saved broker is in this folder. Before the first unlock, the phone cannot read it.
        try? FileManager.default.setAttributes([.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication], ofItemAtPath: dir.path)
        // A phone that a backup restores must pair again: the device key is not in the backup.
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? dir.setResourceValues(values)
        self.dir = dir
        IntentBridge.deny = { [weak self] id in await self?.denyFromLockScreen(id) ?? false }
        startCore()
        watchActivities()
    }

    /// Starts the core when the keychain gives the device key. Before the first unlock since the
    /// phone started, it cannot, and the app tries again when it comes to the screen.
    private func startCore() {
        guard core == nil, let key = DeviceKey.load(movingFrom: dir) else { return }
        core = Core(directory: dir, deviceName: UIDevice.current.name, deviceKey: key) { [weak self] snap in
            Task { @MainActor in self?.apply(snap) }
        }
        registerPush()
    }

    private func apply(_ new: Snapshot) {
        let now = Date()
        let open = Set(new.items.map(\.id))
        if new.items.map(\.id) != snap.items.map(\.id) { settle() }
        // The extensions accept only pushes that this broker signed.
        if let broker = new.broker {
            BrokerKey.save(hex: broker)
        } else if new.link == "not_paired" {
            BrokerKey.remove()
        }
        deadlines = deadlines.filter { open.contains($0.key) }
        for item in new.items where deadlines[item.id] == nil {
            deadlines[item.id] = now.addingTimeInterval(TimeInterval(item.expiresIn))
        }
        snap = new
        if new.link == "connected" { endFinishedActivities(open: open) }
    }

    private func settle() {
        settling = true
        settleTask?.cancel()
        settleTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(1))
            guard !Task.isCancelled else { return }
            self?.settling = false
        }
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
            startCore()
            if let since = backgroundSince, Date().timeIntervalSince(since) > 5 {
                core?.send(["op": "reconnect"])
            }
            backgroundSince = nil
        default:
            break
        }
    }

    /// Pairs with a new push key, so a message for the key of an earlier pairing does not open.
    /// The core gives the new registration to the broker after the pairing.
    func pair(_ ticket: String) {
        if PushKey.renew() { registerPush() }
        core?.send(["op": "pair", "ticket": ticket])
    }
    func unpair() { core?.send(["op": "unpair"]) }
    func deny(_ id: String) {
        core?.send(["op": "deny", "id": id])
        showSent(id)
    }
    func loadHistory() { core?.send(["op": "load_history"]) }
    func lock() { core?.send(["op": "lock"]) }
    func dismissNotice() { core?.send(["op": "dismiss_notice"]) }
    func unlock(_ password: String) { core?.send(["op": "unlock", "password": password]) }

    /// The Approve button of a card. It does nothing while the list moves.
    func approveTapped(_ item: Item) async {
        guard !settling else { return }
        await approve(item)
    }

    /// Face ID, or the passcode, before each approval: a phone that is open in someone else's
    /// hand must not approve. The sheet names the request, its facts and the reason.
    private func approve(_ item: Item) async {
        let words = Words(item: item)
        let reason = ([words.title, words.item] + words.facts + [words.reason]).filter { !$0.isEmpty }.joined(separator: "\n")
        let context = LAContext()
        authenticating = true
        let passed = (try? await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)) == true
        authenticating = false
        guard passed else { return }
        core?.send(["op": "approve", "id": item.id])
        showSent(item.id)
    }

    /// A tap on a notification: opens the request, and does not approve it.
    func show(_ id: String) {
        focused = id
        page = .requests
    }

    /// The Approve button of a notification or a Live Activity: waits for the connection and
    /// the request, then asks for Face ID.
    func approveWhenReady(_ id: String) async {
        show(id)
        guard await waitFor({ $0.items.contains { $0.id == id } }, seconds: 20),
              let item = snap.items.first(where: { $0.id == id })
        else { return }
        await approve(item)
        focused = nil
    }

    /// The Deny button on the lock screen. iOS starts the app in the background for it, and
    /// gives it some seconds.
    func denyFromLockScreen(_ id: String) async -> Bool {
        guard await waitFor({ $0.link == "connected" && $0.vault != "unknown" }, seconds: 20) else { return false }
        guard snap.items.contains(where: { $0.id == id }) else {
            changeActivity(id, status: "expired", end: true)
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
                self.endUnchecked(activity)
                Task { await self.follow(activity) }
            }
        }
        for activity in Activity<RequestAttributes>.activities {
            endUnchecked(activity)
            Task { await follow(activity) }
        }
    }

    /// Ends a card that the phone cannot check. A relay with the push-to-start token can start
    /// one with a state that only it made. Without a push key the phone cannot check any card,
    /// so a real card stays.
    private func endUnchecked(_ activity: Activity<RequestAttributes>) {
        guard PushKey.privateKey() != nil, activity.content.state.message == nil else { return }
        Task { await activity.end(nil, dismissalPolicy: .immediate) }
    }

    /// Gives the broker the token of each Live Activity, so it can show the answer and end it.
    private func follow(_ activity: Activity<RequestAttributes>) async {
        guard let id = activity.content.state.message?.id else { return }
        for await data in activity.pushTokenUpdates {
            let token = data.map { String(format: "%02x", $0) }.joined()
            core?.sendJSON(["op": "register_activity", "id": id, "token": token])
        }
    }

    /// After an answer, the Live Activity shows "Sent" until the broker's push shows the result.
    private func showSent(_ id: String) {
        changeActivity(id, status: "sent", end: false)
    }

    /// Changes the Live Activity on this phone. The app seals the new state for its own key, so
    /// the widget shows it as content that this app made.
    private func changeActivity(_ id: String, status: String, end: Bool) {
        for activity in Activity<RequestAttributes>.activities {
            guard var message = activity.content.state.message, message.id == id else { continue }
            message.status = status
            message.by = ""
            guard let sealed = PushCrypto.sealForSelf(message) else { continue }
            let staleDate = message.expiresDate
            Task {
                if end {
                    await activity.end(.init(state: .init(e: sealed), staleDate: nil), dismissalPolicy: .after(.now + 5))
                } else {
                    await activity.update(.init(state: .init(e: sealed), staleDate: staleDate))
                }
            }
        }
    }

    /// Ends the Live Activities whose request expired. The broker ends the answered ones with a
    /// push. The list of open requests is not a sign of an answer: it is empty for a moment after
    /// each new connection, and a request that just came in may not be in it yet. A "Sent" card
    /// whose result did not come stays "Sent".
    private func endFinishedActivities(open: Set<String>) {
        for activity in Activity<RequestAttributes>.activities {
            guard let message = activity.content.state.message else {
                endUnchecked(activity)
                continue
            }
            guard message.status == "open" || message.status == "sent" else { continue }
            if message.expiresDate < .now, !open.contains(message.id) {
                changeActivity(message.id, status: message.status == "open" ? "expired" : "sent", end: true)
            }
        }
    }
}
