import SwiftUI

/// The words for a request, as the desktop app shows them (`desktop/src/wording.rs`).
public struct Words: Hashable, Sendable {
    public var title: String
    /// The title without the host, for example `Password for`.
    public var lead: String
    public var host: String
    public var item: String
    public var caller: String
    public var reason: String
    public var oneUse: Bool
    /// What the approval also gives, one sentence each. Each one shows on a line of its own.
    public var facts: [String]

    public init(title: String, kind: String, host: String, item: String, caller: String, reason: String, facts: [String] = []) {
        self.host = host
        self.item = item
        self.caller = caller
        self.reason = reason
        self.facts = facts
        oneUse = kind == "card"
        lead = switch kind {
        case "password": "Password for"
        case "card": "Card for"
        case "identity": "Identity for"
        case "change": "Change the password for"
        case "create": "Save a new login for"
        case "totp": "Save a TOTP key for"
        case "totp_replace": "REPLACE the TOTP key for"
        default: "\(title):"
        }
        self.title = "\(lead) \(host)"
    }

    /// A request from a broker older than `parts`: only its one line.
    public init(title: String, prompt: String) {
        self.title = title
        lead = title
        host = ""
        item = prompt
        caller = ""
        reason = ""
        oneUse = false
        facts = []
    }

    /// The title in at most `limit` characters, for a place that cuts text at its end. A long
    /// host loses its start: its end says who owns the site. The site keeps at least 12
    /// characters; a lead that is then too long loses its end.
    public func title(limit: Int) -> String {
        guard title.count > limit, !host.isEmpty else { return title }
        guard limit > 2 else { return String(title.prefix(max(0, limit))) }
        let room = limit - 2
        let keep = min(host.count, min(room, max(12, room - min(lead.count, room))))
        return "\(lead.prefix(max(0, room - keep))) …\(host.suffix(max(0, keep)))"
    }
}

/// A request's title. A host that does not fit goes on a line of its own and loses its start,
/// not its end: the end says who owns the site.
public struct TitleText: View {
    let words: Words

    public init(_ words: Words) { self.words = words }

    public var body: some View {
        if words.host.isEmpty {
            Text(words.title).lineLimit(2)
        } else {
            ViewThatFits(in: .horizontal) {
                Text(words.title).lineLimit(1)
                VStack(alignment: .leading, spacing: 0) {
                    Text(words.lead).lineLimit(1)
                    Text(words.host).lineLimit(1).truncationMode(.head)
                }
            }
        }
    }
}

/// The facts of a request, each on a line of its own in the warning color. A fact is never cut.
public struct FactLines: View {
    let facts: [String]

    public init(_ facts: [String]) { self.facts = facts }

    public var body: some View {
        if !facts.isEmpty {
            VStack(alignment: .leading, spacing: 2) {
                ForEach(facts, id: \.self) { fact in
                    HStack(alignment: .firstTextBaseline, spacing: 4) {
                        Image(systemName: "exclamationmark.triangle.fill")
                        Text(fact).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            .font(Theme.label)
            .foregroundStyle(Theme.warning)
        }
    }
}

/// The desktop app's colors: Rune's theme tokens (`tok::theme`, `tok::accent`) and the status
/// colors in `desktop/src/ui/widgets.rs`, converted from OKLCH to sRGB. Each follows light and
/// dark mode, as the desktop does.
public enum Theme {
    public static let bg = Color(light: (0.9399, 0.9452, 0.9562, 1), dark: (0.0697, 0.0732, 0.0804, 1))
    public static let card = Color(light: (1, 1, 1, 1), dark: (0.1105, 0.1151, 0.1246, 1))
    public static let cardBorder = Color(light: (0, 0, 0, 0.1), dark: (1, 1, 1, 0.05))
    public static let text = Color(light: (0.1032, 0.1087, 0.1201, 1), dark: (0.9372, 0.9412, 0.9494, 1))
    public static let textSecondary = Color(light: (0.3779, 0.3891, 0.4123, 1), dark: (0.6354, 0.6453, 0.6656, 1))
    public static let controlTrack = Color(light: (0.0776, 0.0864, 0.1047, 0.13), dark: (1, 1, 1, 0.05))
    public static let separator = Color(light: (0, 0, 0, 0.13), dark: (1, 1, 1, 0.055))
    public static let well = Color(light: (0.0776, 0.0864, 0.1047, 0.06), dark: (1, 1, 1, 0.05))
    public static let accent = Color(light: (0.1834, 0.4977, 0.8891, 1), dark: (0.2617, 0.5721, 0.9702, 1))
    public static let good = Color(light: (0, 0.5821, 0.2419, 1), dark: (0.2488, 0.7574, 0.4081, 1))
    public static let warning = Color(light: (0.7785, 0.5093, 0, 1), dark: (0.9356, 0.6573, 0.1908, 1))
    public static let danger = Color(light: (0.7869, 0.184, 0.1989, 1), dark: (0.9986, 0.3913, 0.373, 1))

    /// Rune's type scale (`tok::type_`).
    public static let title = Font.system(size: 13, weight: .semibold)
    public static let body = Font.system(size: 13)
    public static let label = Font.system(size: 12, weight: .medium)
    public static let section = Font.system(size: 11.5, weight: .semibold)
    public static let mono = Font.system(size: 12, weight: .medium, design: .monospaced)

    /// Rune's radii (`tok::radius`): cards, buttons and fields, wells.
    public static let radius: CGFloat = 12
    public static let radiusMD: CGFloat = 8
    public static let radiusSM: CGFloat = 6
    /// A button's height.
    public static let control: CGFloat = 30
}

extension Color {
    init(light: (Double, Double, Double, Double), dark: (Double, Double, Double, Double)) {
        self.init(uiColor: UIColor { traits in
            let c = traits.userInterfaceStyle == .dark ? dark : light
            return UIColor(red: c.0, green: c.1, blue: c.2, alpha: c.3)
        })
    }
}
