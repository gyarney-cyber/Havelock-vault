import CryptoKit
import Foundation

enum TOTP {
    static func code(secret: String, date: Date = Date(), digits: Int = 6, period: TimeInterval = 30) -> String {
        guard let key = base32Decode(secret) else { return "" }
        var counter = UInt64(date.timeIntervalSince1970 / period).bigEndian
        let counterData = Data(bytes: &counter, count: 8)
        let mac = HMAC<Insecure.SHA1>.authenticationCode(for: counterData, using: SymmetricKey(data: key))
        let hash = Array(mac)
        let offset = Int(hash[hash.count - 1] & 0x0f)
        let binary =
            (Int(hash[offset] & 0x7f) << 24)
            | (Int(hash[offset + 1]) << 16)
            | (Int(hash[offset + 2]) << 8)
            | Int(hash[offset + 3])
        let modulo = Int(pow(10.0, Double(digits)))
        return String(format: "%0\(digits)d", binary % modulo)
    }

    static func base32Decode(_ value: String) -> Data? {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        let cleaned = value.uppercased().replacingOccurrences(of: "=", with: "").replacingOccurrences(of: " ", with: "")
        var buffer = 0
        var bits = 0
        var output = Data()
        for character in cleaned {
            guard let index = alphabet.firstIndex(of: character) else { return nil }
            buffer = (buffer << 5) | index
            bits += 5
            if bits >= 8 {
                bits -= 8
                output.append(UInt8((buffer >> bits) & 0xff))
            }
        }
        return output
    }
}
