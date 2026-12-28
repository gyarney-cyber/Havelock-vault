import XCTest
@testable import HavelockVault

final class HV1VectorTests: XCTestCase {
    func testPublishedVectorOpens() throws {
        let url = Bundle(for: HV1VectorTests.self).url(forResource: "test-vectors", withExtension: "json")
        let data = try Data(contentsOf: XCTUnwrap(url))
        let payload = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        let envelopeData = try JSONSerialization.data(withJSONObject: XCTUnwrap(payload?["envelope"]))
        let envelope = try JSONDecoder().decode(HV1Envelope.self, from: envelopeData)
        let opened = try HV1.open(envelope, password: "audit-vector-password")
        XCTAssertEqual(opened.0.accounts.first?.password, "stored-locally")
        XCTAssertEqual(opened.0.accounts.first?.service, "Mail")
    }

    func testWrongPasswordFails() throws {
        let url = Bundle(for: HV1VectorTests.self).url(forResource: "test-vectors", withExtension: "json")
        let data = try Data(contentsOf: XCTUnwrap(url))
        let payload = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        let envelopeData = try JSONSerialization.data(withJSONObject: XCTUnwrap(payload?["envelope"]))
        let envelope = try JSONDecoder().decode(HV1Envelope.self, from: envelopeData)
        XCTAssertThrowsError(try HV1.open(envelope, password: "wrong-password"))
    }

    func testRFC6238Sha1Vector() {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        let date = Date(timeIntervalSince1970: 59)
        XCTAssertEqual(TOTP.code(secret: secret, date: date, digits: 8), "94287082")
    }
}
