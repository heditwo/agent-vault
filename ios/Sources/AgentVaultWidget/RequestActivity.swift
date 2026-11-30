import ActivityKit
import AppIntents
import Shared
import SwiftUI
import WidgetKit

@main
struct AgentVaultWidgets: WidgetBundle {
    var body: some Widget {
        RequestActivity()
    }
}

/// The desktop's corner card (`card_view` in `desktop/src/ui/mod.rs`), on the lock screen and
/// in the Dynamic Island.
struct RequestActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: RequestAttributes.self) { context in
            CornerCard(message: context.state.message, stale: context.isStale)
                .padding(12)
                .activityBackgroundTint(Theme.card)
                .activitySystemActionForegroundColor(Theme.text)
        } dynamicIsland: { context in
            let message = context.state.message
            // The expanded island has a fixed height and round corners: one column, one line for
            // each part, kept away from the corners.
            return DynamicIsland {
                DynamicIslandExpandedRegion(.bottom) {
                    IslandCard(message: message, stale: context.isStale)
                        .padding(.horizontal, 14)
                        .padding(.bottom, 8)
                }
            } compactLeading: {
                Image(systemName: "lock.fill").foregroundStyle(Theme.accent)
            } compactTrailing: {
                if let message, !message.isOpen || context.isStale {
                    Text(Outcome(message: message, stale: context.isStale).short)
                        .font(.caption2)
                        .foregroundStyle(Outcome(message: message, stale: context.isStale).color)
                } else if let message {
                    // The end of the host says who owns the site.
                    Text(message.parts.host).font(.caption2).foregroundStyle(Theme.textSecondary).lineLimit(1).truncationMode(.head).frame(maxWidth: 80)
                }
            } minimal: {
                Image(systemName: "lock.fill").foregroundStyle(Theme.accent)
            }
            .keylineTint(Theme.accent)
        }
    }
}

struct CornerCard: View {
    let message: PushMessage?
    let stale: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: "lock.fill").font(.system(size: 13, weight: .semibold)).foregroundStyle(Theme.accent)
                Text("Agent Vault").font(Theme.label).foregroundStyle(Theme.textSecondary)
                Spacer()
            }
            if let message {
                if message.isOpen && !stale {
                    Request(message: message)
                } else {
                    let outcome = Outcome(message: message, stale: stale)
                    VStack(alignment: .leading, spacing: 2) {
                        TitleText(message.words).font(Theme.title).foregroundStyle(Theme.text)
                        Text(outcome.label).font(Theme.label).foregroundStyle(outcome.color)
                    }
                }
            } else {
                Unchecked()
            }
        }
    }
}

/// One open request with its Approve and Deny buttons, as `request` in the desktop's
/// `widgets.rs` draws it with `compact`.
struct Request: View {
    let message: PushMessage

    var body: some View {
        let words = message.words
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    TitleText(words).font(Theme.title).foregroundStyle(Theme.text)
                    Spacer(minLength: 0)
                    if words.oneUse {
                        Text("One use").font(Theme.label).foregroundStyle(Theme.textSecondary)
                    }
                }
                if !words.item.isEmpty {
                    Text(words.item).font(Theme.body).foregroundStyle(Theme.text).lineLimit(2)
                }
                FactLines(words.facts)
            }
            if !words.reason.isEmpty {
                VStack(alignment: .leading, spacing: 2) {
                    if !words.caller.isEmpty {
                        Text(words.caller).font(Theme.label).foregroundStyle(Theme.textSecondary).lineLimit(1)
                    }
                    Text(words.reason).font(Theme.body).foregroundStyle(Theme.text).lineLimit(2)
                }
                .padding(.horizontal, 8).padding(.vertical, 6)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.well, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
            }
            Buttons(id: message.id)
        }
    }
}

struct IslandCard: View {
    let message: PushMessage?
    let stale: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Image(systemName: "lock.fill").font(.system(size: 11, weight: .semibold)).foregroundStyle(Theme.accent)
                if let message {
                    TitleText(message.words).font(Theme.title).foregroundStyle(Theme.text)
                } else {
                    Text("Vault request").font(Theme.title).foregroundStyle(Theme.text)
                }
            }
            if let message {
                if message.isOpen && !stale {
                    if !message.words.item.isEmpty {
                        Text(message.words.item).font(Theme.body).foregroundStyle(Theme.text).lineLimit(1)
                    }
                    FactLines(message.words.facts)
                    if !message.words.reason.isEmpty {
                        Text(message.words.reason)
                            .font(Theme.body)
                            .foregroundStyle(Theme.text)
                            .lineLimit(1)
                            .padding(.horizontal, 8).padding(.vertical, 4)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Theme.well, in: RoundedRectangle(cornerRadius: Theme.radiusSM, style: .continuous))
                    }
                    Buttons(id: message.id)
                } else {
                    let outcome = Outcome(message: message, stale: stale)
                    Text(outcome.label).font(Theme.label).foregroundStyle(outcome.color)
                }
            } else {
                Text(Unchecked.text).font(Theme.body).foregroundStyle(Theme.textSecondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// A state that did not pass the checks: the relay's fixed text, and no buttons.
struct Unchecked: View {
    static let title = "Vault request"
    static let text = "An agent asks for access."

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(Self.title).font(Theme.title).foregroundStyle(Theme.text)
            Text(Self.text).font(Theme.body).foregroundStyle(Theme.textSecondary)
        }
    }
}

struct Buttons: View {
    let id: String

    var body: some View {
        HStack(spacing: 8) {
            Link(destination: Links.approve(id)) {
                ButtonFace(label: "Approve", fill: Theme.accent, color: .white)
            }
            #if APP_INTENTS
            Button(intent: DenyIntent(id: id)) {
                ButtonFace(label: "Deny", fill: Theme.controlTrack, color: Theme.text)
            }
            .buttonStyle(.plain)
            #else
            Link(destination: Links.deny(id)) {
                ButtonFace(label: "Deny", fill: Theme.controlTrack, color: Theme.text)
            }
            #endif
        }
    }
}

struct ButtonFace: View {
    let label: String
    let fill: Color
    let color: Color

    var body: some View {
        Text(label)
            .font(Theme.label)
            .frame(height: Theme.control)
            .padding(.horizontal, 12)
            .background(fill, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .foregroundStyle(color)
    }
}

/// The result and who gave it, with the History page's words (`outcome` in `history.rs`).
struct Outcome {
    let message: PushMessage
    let stale: Bool

    private var status: String { (stale || !message.isOpen) && message.status == "open" ? "expired" : message.status }

    var short: String {
        switch status {
        case "approved": "Approved"
        case "denied": "Denied"
        case "expired": "Not answered"
        case "sent": "Sent"
        default: "Failed"
        }
    }

    var label: String {
        switch message.by {
        case "": short
        case "phone": "\(short) on the phone"
        default: "\(short) on \(message.by)"
        }
    }

    var color: Color {
        switch status {
        case "approved": Theme.good
        case "denied", "failed": Theme.danger
        default: Theme.textSecondary
        }
    }
}
