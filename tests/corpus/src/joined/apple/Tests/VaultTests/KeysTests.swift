import CryptoKit
import XCTest

final class KeysTests: XCTestCase {
    func testLength() {
        XCTAssertEqual(Array(SHA384.hash(data: [1])).count, 48) // ships: unknown
    }
}
