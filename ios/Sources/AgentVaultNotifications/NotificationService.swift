import Shared
import UserNotifications

/// Opens the encrypted request in a push, so the notification shows the site, the item and the
/// reason. The relay and Apple only saw the blob.
final class NotificationService: UNNotificationServiceExtension {
    override func didReceive(_ request: UNNotificationRequest, withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void) {
        let content = (request.content.mutableCopy() as? UNMutableNotificationContent) ?? UNMutableNotificationContent()
        guard let blob = request.content.userInfo["e"] as? String else {
            contentHandler(content)
            return
        }
        content.userInfo.removeValue(forKey: "e")
        if let notice = PushCrypto.openNotice(blob) {
            content.title = "Agent Vault"
            content.body = notice
            contentHandler(content)
            return
        }
        guard let message = PushCrypto.open(blob) else {
            contentHandler(content)
            return
        }
        // The desktop's notification: the title, then the item and the reason (`Words::body`).
        let words = message.words
        content.title = words.title
        content.body = [words.item, words.reason].filter { !$0.isEmpty }.joined(separator: "\n")
        content.categoryIdentifier = "REQUEST"
        content.threadIdentifier = "requests"
        content.userInfo["id"] = message.id
        content.userInfo.removeValue(forKey: "e")
        content.relevanceScore = 1
        contentHandler(content)
    }
}
