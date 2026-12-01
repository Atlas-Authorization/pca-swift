import XCTest
@testable import AtlasPCAMpc

/// OtRandom.bytes(n) returns exactly n bytes (the little-endian bytes of consecutive 64-bit draws), whatever n is: the protocol sizes are
/// multiples of eight, so a draw boundary inside the request is only exercised here.
final class OtRandomBytesTests: XCTestCase {
    func testBytesHasExactlyTheRequestedLengthAndIsAPrefixStream() {
        for n in 0...40 {
            let got = PCAMpc.OtRandom.splitMix(seed: 7).bytes(n)
            XCTAssertEqual(got.count, n, "bytes(\(n))")
            let longer = PCAMpc.OtRandom.splitMix(seed: 7).bytes(n + 9)
            XCTAssertEqual(Array(longer.prefix(n)), got, "bytes(\(n)) is a prefix of bytes(\(n + 9))")
        }
    }
}
