import Shared
import SwiftUI

extension Words {
    init(item: Item) {
        if let parts = item.parts {
            self.init(title: item.title, kind: parts.kind, host: parts.host, item: parts.item, caller: parts.caller, reason: parts.reason, facts: parts.facts ?? [])
        } else {
            self.init(title: item.title, prompt: item.prompt)
        }
    }

    init(entry: HistoryEntry) {
        if let parts = entry.parts {
            self.init(title: entry.title, kind: parts.kind, host: parts.host, item: parts.item, caller: parts.caller, reason: parts.reason, facts: parts.facts ?? [])
        } else {
            self.init(title: entry.title, prompt: entry.prompt)
        }
    }
}

enum Level {
    case good, warning, bad, quiet

    var color: Color {
        switch self {
        case .good: Theme.good
        case .warning: Theme.warning
        case .bad: Theme.danger
        case .quiet: Theme.textSecondary
        }
    }
}

/// The broker's fingerprint as `agent-vault device add` shows it: the first 16 hexadecimal
/// characters of its key, in upper case, in groups of 4.
func fingerprint(broker hex: String) -> String? {
    guard hex.count == 64, hex.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
    let head = Array(hex.prefix(16).uppercased())
    return stride(from: 0, to: 16, by: 4).map { String(head[$0 ..< $0 + 4]) }.joined(separator: "-")
}

/// The fingerprint of the broker in a ticket (`av1.<broker key>.<token>`), or nil when the
/// text is not a ticket.
func fingerprint(ticket: String) -> String? {
    let parts = ticket.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ".", maxSplits: 2, omittingEmptySubsequences: false)
    guard parts.count == 3, parts[0] == "av1", !parts[2].isEmpty else { return nil }
    return fingerprint(broker: String(parts[1]))
}

/// If agents can get passwords now, in one or two words.
func status(_ snap: Snapshot) -> (String, Level) {
    switch (snap.link, snap.vault) {
    case ("connecting", _): ("Connecting…", .quiet)
    case ("not_paired", _): ("Not paired", .warning)
    case ("offline", _): ("Offline", .bad)
    case (_, "unlocked"): ("Unlocked", .good)
    case (_, "locked"): ("Locked", .warning)
    case (_, "logged_out"): ("Signed out", .warning)
    default: ("Connected", .good)
    }
}
