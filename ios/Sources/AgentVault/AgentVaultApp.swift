import Shared
import SwiftUI
import UserNotifications

@main
struct AgentVaultApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @State private var model = Model.shared
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .tint(Theme.accent)
                .onChange(of: phase) { _, phase in model.phaseChanged(to: phase) }
                .onOpenURL { url in
                    switch Links.parse(url) {
                    case let (.approve, id)?: Task { await model.approveWhenReady(id) }
                    case let (.deny, id)?: Task { _ = await model.denyFromLockScreen(id) }
                    case nil: break
                    }
                }
        }
    }
}

final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        let approve = UNNotificationAction(identifier: "APPROVE", title: "Approve", options: [.foreground, .authenticationRequired], icon: .init(systemImageName: "faceid"))
        let deny = UNNotificationAction(identifier: "DENY", title: "Deny", options: [.destructive], icon: .init(systemImageName: "xmark"))
        center.setNotificationCategories([UNNotificationCategory(identifier: "REQUEST", actions: [approve, deny], intentIdentifiers: [])])
        center.requestAuthorization(options: [.alert, .sound, .badge]) { granted, _ in
            guard granted else { return }
            DispatchQueue.main.async { application.registerForRemoteNotifications() }
        }
        _ = MainActor.assumeIsolated { Model.shared }
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken token: Data) {
        MainActor.assumeIsolated { Model.shared.setAPNsToken(token) }
    }

    /// The app shows the request itself while it is open.
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        [.list]
    }

    /// The ID comes from the encrypted request, after the same checks as in the notification
    /// service extension. A tap on the notification only opens the request: Approve is a button.
    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let info = response.notification.request.content.userInfo
        guard info["k"] as? String == "alert", let blob = info["e"] as? String,
              let id = PushCrypto.open(blob, kind: .alert)?.id
        else { return }
        switch response.actionIdentifier {
        case "DENY":
            _ = await Model.shared.denyFromLockScreen(id)
        case "APPROVE":
            await Model.shared.approveWhenReady(id)
        case UNNotificationDefaultActionIdentifier:
            Model.shared.show(id)
        default:
            break
        }
    }
}

/// The desktop window (`desktop/src/ui/mod.rs`): the title bar with the tabs and the status,
/// a line, then the page.
struct RootView: View {
    @Environment(Model.self) private var model
    @Environment(\.scenePhase) private var phase

    var body: some View {
        VStack(spacing: 0) {
            TitleBar()
            Rectangle().fill(Theme.separator).frame(height: 1)
            Group {
                switch model.page {
                case .requests: RequestsView()
                case .history: HistoryView()
                case .settings: SettingsView()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        }
        .background(Theme.bg.ignoresSafeArea())
        .overlay(alignment: .bottom) { NoticeBar() }
        .overlay {
            // The app switcher keeps a picture of the screen. The Face ID sheet itself names the
            // request, its facts and the reason, so the person still sees what they approve.
            if phase != .active {
                ZStack {
                    Theme.bg
                    Image(systemName: "lock.fill").font(.system(size: 28, weight: .semibold)).foregroundStyle(Theme.accent)
                }
                .ignoresSafeArea()
            }
        }
        .animation(.snappy(duration: 0.2), value: model.snap.items)
        .animation(.snappy(duration: 0.2), value: model.snap.notice)
    }
}

struct TitleBar: View {
    @Environment(Model.self) private var model

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: "lock.fill").font(.system(size: 13, weight: .semibold)).foregroundStyle(Theme.accent)
            Spacer().frame(width: 4)
            Tab(label: "Requests", page: .requests, count: model.snap.items.count)
            Tab(label: "History", page: .history)
            Tab(label: "Settings", page: .settings)
            Spacer(minLength: 8)
            StatusBadge()
        }
        .padding(.horizontal, 12)
        .frame(height: 40)
    }
}

struct Tab: View {
    @Environment(Model.self) private var model
    let label: String
    let page: Page
    var count = 0

    var body: some View {
        let active = model.page == page
        Button { model.page = page } label: {
            HStack(spacing: 6) {
                Text(label).font(Theme.label).foregroundStyle(active ? Theme.text : Theme.textSecondary)
                if page == .requests && count > 0 {
                    Text("\(count)")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 5)
                        .frame(minWidth: 16, minHeight: 16)
                        .background(Theme.accent, in: Capsule())
                }
            }
            .padding(.horizontal, 8)
            .frame(height: 26)
            .background(active ? Theme.controlTrack : .clear, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
        }
        .buttonStyle(.plain)
    }
}

/// A dot and one or two words: if agents can get passwords now.
struct StatusBadge: View {
    @Environment(Model.self) private var model

    var body: some View {
        let (label, level) = status(model.snap)
        HStack(spacing: 6) {
            Circle().fill(level.color).frame(width: 7, height: 7)
            Text(label).font(Theme.label).foregroundStyle(Theme.textSecondary).lineLimit(1)
        }
    }
}

/// The result of a command, over the bottom of the window. A press removes it.
struct NoticeBar: View {
    @Environment(Model.self) private var model

    var body: some View {
        if let notice = model.snap.notice {
            Text(notice.text)
                .font(Theme.label)
                .foregroundStyle(Theme.text)
                .lineLimit(3)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 12).padding(.vertical, 8)
                .background(Theme.card, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(notice.error ? Theme.danger.opacity(0.45) : Theme.cardBorder))
                .shadow(color: .black.opacity(0.28), radius: 9, y: 6)
                .padding(.horizontal, 24)
                .padding(.bottom, 12)
                .onTapGesture { model.dismissNotice() }
                .transition(.opacity.combined(with: .offset(y: 8)))
        }
    }
}
