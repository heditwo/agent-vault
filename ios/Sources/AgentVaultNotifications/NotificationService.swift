import Shared
import UserNotifications

/// Opens the encrypted request in a push, so the notification shows the site, the item and the
/// reason. The relay and Apple only saw the blob. A push that the paired broker did not sign,
/// or that expired, keeps the text that the relay put in the push and loses its buttons.
final class NotificationService: UNNotificationServiceExtension {
    override func didReceive(_ request: UNNotificationRequest, withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void) {
        let content = (request.content.mutableCopy() as? UNMutableNotificationContent) ?? UNMutableNotificationContent()
        // The relay writes the category and the subtitle of the push, and the broker signs only
        // the message. So they must not stay: only an open request that the broker signed gets
        // the buttons.
        content.categoryIdentifier = ""
        content.subtitle = ""
        // The app opens `e` again when the person answers, so the ID comes only from a checked
        // message.
        let blob = request.content.userInfo["e"] as? String
        switch (request.content.userInfo["k"] as? String, blob) {
        case let ("notice", blob?):
            if let notice = PushCrypto.openNotice(blob) {
                content.title = "Agent Vault"
                content.body = notice
            }
        case let ("alert", blob?):
            guard let message = PushCrypto.open(blob, kind: .alert) else { break }
            // The desktop's notification: the title, then the facts, the item and the reason
            // (`Words::body`). The facts come first, so iOS does not cut them.
            let words = message.words
            content.title = words.title(limit: 40)
            content.body = (words.facts.map { "⚠︎ \($0)" } + [words.item, words.reason]).filter { !$0.isEmpty }.joined(separator: "\n")
            content.categoryIdentifier = message.isOpen ? "REQUEST" : ""
            content.threadIdentifier = "requests"
            content.relevanceScore = 1
        default:
            content.categoryIdentifier = ""
        }
        contentHandler(content)
    }
}
