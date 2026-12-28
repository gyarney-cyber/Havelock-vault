import Foundation
import Security

enum APIError: Error, LocalizedError {
    case message(String)
    var errorDescription: String? {
        if case let .message(text) = self { return text }
        return "The server request failed."
    }
}

final class APIClient: NSObject, URLSessionDelegate {
    var caPEM: String = ""

    private lazy var session: URLSession = {
        URLSession(configuration: .ephemeral, delegate: self, delegateQueue: nil)
    }()

    func claim(ticket: PairTicket, keys: DeviceKeys) async throws -> String {
        let body: [String: String] = [
            "ticketId": ticket.ticketId,
            "secret": ticket.secret,
            "deviceName": "iPhone",
            "platform": "ios",
            "signPublicKey": keys.signPublicKey,
            "hpkePublicKey": keys.hpkePublicKey,
        ]
        let payload = try await send(api: ticket.api, method: "POST", path: "/pair/claim", body: body, keys: nil)
        guard let deviceId = payload["deviceId"] as? String else {
            throw APIError.message("Pairing did not return a device id.")
        }
        return deviceId
    }

    func pairStatus(ticket: PairTicket) async throws -> Bool {
        let path = "/pair/\(ticket.ticketId)"
        let encoded = ticket.secret.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? ticket.secret
        let payload = try await send(api: ticket.api, method: "GET", path: path, query: "secret=\(encoded)", body: nil, keys: nil)
        return payload["trusted"] as? Bool ?? false
    }

    func pullVault(api: String, email: String, keys: DeviceKeys) async throws -> HV1Envelope {
        let path = "/vaults/\(email)"
        let data = try await sendData(api: api, method: "GET", path: path, query: nil, body: nil, keys: keys)
        return try JSONDecoder().decode(HV1Envelope.self, from: data)
    }

    func pushVault(api: String, email: String, keys: DeviceKeys, envelope: HV1Envelope) async throws {
        let path = "/vaults/\(email)"
        let body = try JSONEncoder().encode(envelope)
        _ = try await sendData(api: api, method: "PUT", path: path, query: nil, body: body, keys: keys, contentType: "application/json")
    }

    private func send(api: String, method: String, path: String, query: String? = nil, body: [String: String]?, keys: DeviceKeys?) async throws -> [String: Any] {
        let data = try await sendData(
            api: api,
            method: method,
            path: path,
            query: query,
            body: body.map { try JSONSerialization.data(withJSONObject: $0) } ?? nil,
            keys: keys,
            contentType: body == nil ? nil : "application/json"
        )
        return (try JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
    }

    private func sendData(
        api: String,
        method: String,
        path: String,
        query: String?,
        body: Data?,
        keys: DeviceKeys?,
        contentType: String? = nil
    ) async throws -> Data {
        let base = api.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        var urlString = base + path
        if let query {
            urlString += "?\(query)"
        }
        guard let url = URL(string: urlString) else {
            throw APIError.message("The server URL is not valid.")
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.httpBody = body
        if let contentType {
            request.setValue(contentType, forHTTPHeaderField: "Content-Type")
        }
        if let keys, let deviceId = keys.deviceId {
            let timestamp = String(Date().timeIntervalSince1970)
            let nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
            let signature = try DeviceCrypto.signRequest(
                privateKey: keys.signPrivateKey,
                method: method,
                path: path,
                timestamp: timestamp,
                nonce: nonce,
                body: body ?? Data()
            )
            request.setValue(deviceId, forHTTPHeaderField: "X-Havelock-Device")
            request.setValue(timestamp, forHTTPHeaderField: "X-Havelock-Timestamp")
            request.setValue(nonce, forHTTPHeaderField: "X-Havelock-Nonce")
            request.setValue(signature, forHTTPHeaderField: "X-Havelock-Signature")
        }
        let (data, response) = try await session.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        if status >= 400 {
            let detail = ((try? JSONSerialization.jsonObject(with: data) as? [String: Any])?["detail"] as? String) ?? "The server refused the request."
            throw APIError.message(detail)
        }
        return data
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust
        else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        if !caPEM.isEmpty, let cert = certificate(from: caPEM) {
            SecTrustSetAnchorCertificates(trust, [cert] as CFArray)
            SecTrustSetAnchorCertificatesOnly(trust, false)
        }
        var error: CFError?
        if SecTrustEvaluateWithError(trust, &error) {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }

    private func certificate(from pem: String) -> SecCertificate? {
        let cleaned = pem
            .replacingOccurrences(of: "-----BEGIN CERTIFICATE-----", with: "")
            .replacingOccurrences(of: "-----END CERTIFICATE-----", with: "")
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: "\r", with: "")
        guard let data = Data(base64Encoded: cleaned) else { return nil }
        return SecCertificateCreateWithData(nil, data as CFData)
    }
}

struct PairTicket: Codable {
    var api: String
    var email: String
    var ticketId: String
    var secret: String
    var matchCode: String
    var fingerprint: String
    var expiresAt: Double
}
