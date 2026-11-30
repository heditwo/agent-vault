import Shared
import SwiftUI

// The desktop app's parts (`desktop/src/ui/widgets.rs`), with its sizes and colors.

enum Tone { case primary, plain, danger }

/// A button: a filled accent one, or a plain one on the control track.
struct DesktopButton: View {
    let label: String
    var tone: Tone = .plain
    var enabled = true
    /// The command of this button runs: it keeps its color, so the person sees which one it is.
    var busy = false
    var grow = false
    let action: () -> Void

    var body: some View {
        let (fill, color): (Color, Color) = switch (tone, enabled || busy) {
        case (_, false): (Theme.controlTrack, Theme.textSecondary)
        case (.primary, true): (Theme.accent.opacity(busy ? 0.55 : 1), .white)
        case (.plain, true): (Theme.controlTrack, Theme.text)
        case (.danger, true): (Theme.controlTrack, Theme.danger)
        }
        Button(action: action) {
            Text(label)
                .font(Theme.label)
                .frame(maxWidth: grow ? .infinity : nil)
                .frame(height: Theme.control)
                .padding(.horizontal, 12)
                .background(fill, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .foregroundStyle(color)
        }
        .buttonStyle(.plain)
        .disabled(!enabled || busy)
    }
}

/// A card with a border, for one subject.
struct Panel<Content: View>: View {
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 12) { content }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.radius, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Theme.radius, style: .continuous).strokeBorder(Theme.cardBorder))
    }
}

struct Heading: View {
    let text: String
    init(_ text: String) { self.text = text }

    var body: some View {
        Text(text).font(Theme.title).foregroundStyle(Theme.text)
    }
}

/// A command for the vault machine, in the fixed-width font and in a frame of its own.
struct CommandLine: View {
    let line: String
    init(_ line: String) { self.line = line }

    var body: some View {
        Text(line)
            .font(Theme.mono)
            .foregroundStyle(Theme.text)
            .textSelection(.enabled)
            .padding(.horizontal, 8).padding(.vertical, 6)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.well, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
    }
}

/// A text field in the desktop's frame.
struct FieldFrame<Content: View>: View {
    @ViewBuilder var content: Content

    var body: some View {
        content
            .font(Theme.body)
            .padding(.horizontal, 8)
            .frame(height: 32)
            .background(Theme.bg, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Theme.cardBorder))
    }
}

struct Problem: View {
    let message: String?

    var body: some View {
        if let message {
            Text(message).font(Theme.label).foregroundStyle(Theme.danger)
        }
    }
}

/// A line of quiet text in the middle of the page, for a page with nothing to show.
struct Quiet: View {
    let line: String
    init(_ line: String) { self.line = line }

    var body: some View {
        Text(line)
            .font(Theme.body)
            .foregroundStyle(Theme.textSecondary)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

/// One open request with its Approve and Deny buttons, without a frame.
struct RequestBody: View {
    @Environment(Model.self) private var model
    let item: Item

    var body: some View {
        let words = Words(item: item)
        let idle = model.snap.busy == nil && model.snap.link == "connected"
        let settled = !model.settling
        let approving = model.isBusy("approve", item.id)
        let denying = model.isBusy("deny", item.id)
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
                    Text(words.item).font(Theme.body).foregroundStyle(Theme.text).lineLimit(3)
                }
                FactLines(words.facts)
            }
            if !words.reason.isEmpty {
                // The agent wrote the reason. A frame of its own keeps it apart from the site and
                // the item, which come from the broker and the vault.
                VStack(alignment: .leading, spacing: 2) {
                    if !words.caller.isEmpty {
                        Text(words.caller).font(Theme.label).foregroundStyle(Theme.textSecondary).lineLimit(1)
                    }
                    Text(words.reason).font(Theme.body).foregroundStyle(Theme.text).lineLimit(4)
                }
                .padding(.horizontal, 8).padding(.vertical, 6)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.well, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
            }
            HStack(spacing: 8) {
                DesktopButton(label: approving ? "Approving…" : "Approve", tone: .primary, enabled: idle && settled, busy: approving) {
                    Task { await model.approveTapped(item) }
                }
                DesktopButton(label: denying ? "Denying…" : "Deny", enabled: idle, busy: denying) {
                    model.deny(item.id)
                }
            }
        }
    }
}
