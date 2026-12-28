import UIKit
import UniformTypeIdentifiers

enum Clipboard {
    static func copy(_ value: String, clearAfter seconds: TimeInterval = 30) {
        UIPasteboard.general.setItems(
            [[UTType.utf8PlainText.identifier: value]],
            options: [.expirationDate: Date().addingTimeInterval(seconds)]
        )
    }
}
