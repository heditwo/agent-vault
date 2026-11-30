import Shared
import SwiftUI

/// The desktop's `FORGET_EFFECT`, for this device.
let forgetEffect = "This iPhone shows no requests until you pair it again."

/// The History page (`desktop/src/ui/history.rs`).
struct HistoryView: View {
    @Environment(Model.self) private var model

    var body: some View {
        Group {
            if let entries = model.snap.history {
                if entries.isEmpty {
                    Quiet("No requests yet")
                } else {
                    ScrollView {
                        VStack(spacing: 0) {
                            ForEach(Array(entries.enumerated()), id: \.offset) { i, entry in
                                if i > 0 { Rectangle().fill(Theme.separator).frame(height: 1) }
                                HistoryRow(entry: entry)
                            }
                        }
                        .padding(.horizontal, 12)
                        .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.radius, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: Theme.radius, style: .continuous).strokeBorder(Theme.cardBorder))
                        .padding(.horizontal, 24)
                        .padding(.top, 12)
                    }
                    .refreshable { model.loadHistory() }
                }
            } else {
                Quiet(model.snap.link == "connected" ? "Loading…" : "History shows when the vault is connected.")
            }
        }
        .onAppear { model.loadHistory() }
    }
}

struct HistoryRow: View {
    let entry: HistoryEntry

    var body: some View {
        let words = Words(entry: entry)
        let detail = [words.item, words.reason].filter { !$0.isEmpty }.joined(separator: " · ")
        let (result, color) = outcome
        VStack(alignment: .leading, spacing: 2) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                TitleText(words).font(Theme.title).foregroundStyle(Theme.text)
                Spacer(minLength: 0)
                Text(ago).font(Theme.label).foregroundStyle(Theme.textSecondary)
            }
            FactLines(words.facts)
            if !detail.isEmpty {
                Text(detail).font(Theme.body).foregroundStyle(Theme.textSecondary).lineLimit(2)
            }
            Text(result).font(Theme.label).foregroundStyle(color)
        }
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var ago: String {
        let seconds = max(0, Int(Date().timeIntervalSince1970) - Int(entry.time))
        switch seconds {
        case ..<60: return "Now"
        case ..<3600: return "\(seconds / 60) min"
        case ..<86400: return "\(seconds / 3600) h"
        default: return "\(seconds / 86400) d"
        }
    }

    /// The result and who gave it, for example `Approved on Windows PC`.
    private var outcome: (String, Color) {
        let (label, color): (String, Color) = switch entry.status {
        case "approved": ("Approved", Theme.good)
        case "denied": ("Denied", Theme.danger)
        case "expired": ("Not answered", Theme.textSecondary)
        case "undelivered": ("Not delivered", Theme.textSecondary)
        default: ("Failed", Theme.danger)
        }
        switch entry.by {
        case "": return (label, color)
        case "phone": return ("\(label) on the phone", color)
        case "earlier approval": return ("Approved earlier", color)
        default: return ("\(label) on \(entry.by)", color)
        }
    }
}

/// The button that removes the pairing. A first press asks, and a second press does it.
struct ForgetControl: View {
    @Environment(Model.self) private var model

    var body: some View {
        let idle = model.snap.busy == nil
        let forgetting = model.isBusy("unpair")
        if !model.confirmForget && !forgetting {
            DesktopButton(label: "Forget this vault", enabled: idle) { model.confirmForget = true }
        } else {
            HStack(spacing: 8) {
                DesktopButton(label: "Cancel", enabled: idle) { model.confirmForget = false }
                DesktopButton(label: forgetting ? "Forgetting…" : "Forget", tone: .danger, enabled: idle, busy: forgetting) {
                    model.confirmForget = false
                    model.unpair()
                }
            }
        }
    }
}

/// The Settings page (`desktop/src/ui/settings.rs`): only the Vault group. The others are for
/// the desktop's window, tray and updater.
struct SettingsView: View {
    @Environment(Model.self) private var model

    var body: some View {
        ScrollView {
            if model.snap.link != "not_paired" {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Vault").font(Theme.section).foregroundStyle(Theme.textSecondary).padding(.leading, 12)
                    VStack(spacing: 0) {
                        if let vaultRow { vaultRow; Rectangle().fill(Theme.separator).frame(height: 1) }
                        if let print = model.snap.broker.flatMap({ fingerprint(broker: $0) }) {
                            SettingLine(title: "Vault fingerprint") { Text(print).font(Theme.mono).foregroundStyle(Theme.text).textSelection(.enabled) }
                            Rectangle().fill(Theme.separator).frame(height: 1)
                        }
                        SettingLine(
                            title: model.confirmForget ? "Forget this vault?" : "This iPhone is paired",
                            note: model.confirmForget ? forgetEffect : nil
                        ) { ForgetControl() }
                    }
                    .padding(.horizontal, 12)
                    .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.radius, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: Theme.radius, style: .continuous).strokeBorder(Theme.cardBorder))
                }
                .padding(.horizontal, 24)
                .padding(.top, 12)
            }
        }
    }

    private var vaultRow: AnyView? {
        let idle = model.snap.busy == nil
        let locking = model.isBusy("lock")
        guard model.snap.link == "connected" else { return nil }
        switch model.snap.vault {
        case "unlocked":
            return AnyView(SettingLine(title: "Unlocked") {
                DesktopButton(label: locking ? "Locking…" : "Lock", enabled: idle, busy: locking) { model.lock() }
            })
        case "locked":
            return AnyView(SettingLine(title: "Locked") {
                DesktopButton(label: "Unlock…", enabled: idle) {
                    model.focusPassword = true
                    model.page = .requests
                }
            })
        case "logged_out":
            return AnyView(SettingLine(title: "Not signed in to Bitwarden") { EmptyView() })
        default:
            return nil
        }
    }
}

/// One row: a title, and a note only where the title does not say what the control does.
struct SettingLine<Control: View>: View {
    let title: String
    var note: String?
    @ViewBuilder var control: Control

    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(Theme.body).foregroundStyle(Theme.text)
                if let note { Text(note).font(Theme.label).foregroundStyle(Theme.textSecondary) }
            }
            Spacer(minLength: 0)
            control
        }
        .padding(.vertical, 8)
        .frame(minHeight: 44)
    }
}
