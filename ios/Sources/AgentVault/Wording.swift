import Shared
import SwiftUI

extension Words {
    init(item: Item) {
        if let parts = item.parts {
            self.init(title: item.title, kind: parts.kind, host: parts.host, item: parts.item, caller: parts.caller, reason: parts.reason)
        } else {
            self.init(title: item.title, prompt: item.prompt)
        }
    }

    init(entry: HistoryEntry) {
        if let parts = entry.parts {
            self.init(title: entry.title, kind: parts.kind, host: parts.host, item: parts.item, caller: parts.caller, reason: parts.reason)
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
