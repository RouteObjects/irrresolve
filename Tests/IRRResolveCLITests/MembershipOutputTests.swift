//===----------------------------------------------------------------------===//
//
// This source file is part of the irrresolve project.
//
// Copyright (c) 2026 Craig A. Munro
//
// Licensed under the Apache License, Version 2.0.
// See the LICENSE file for details.
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Foundation
import Testing

@testable import IRRResolveCLI

struct MembershipOutputTests {
    private func document(_ members: [UInt32]) -> MembershipDocument {
        MembershipDocument(
            name: "AS-LAB", members: members,
            query: .init(host: "127.0.0.1", port: 4343, sources: ["LABB", "LABA"]))
    }

    @Test func rawContainsOnlyCanonicalASNsAndFinalLF() throws {
        let bytes = try MembershipOutput.render(document([0, 64_496, 64_497, .max]), as: .raw)
        #expect(bytes == Data("AS0\nAS64496\nAS64497\nAS4294967295\n".utf8))
        #expect(try MembershipOutput.render(document([]), as: .raw, limit: 0).isEmpty)
    }

    @Test func jsonIsDeterministicAndKeepsNumbersAndSourceOrder() throws {
        let bytes = try MembershipOutput.render(document([64_496, 64_497]), as: .json)
        let expected =
            #"{"kind":"as-set","members":[64496,64497],"name":"AS-LAB","query":{"host":"127.0.0.1","mode":"server-recursive","port":4343,"sources":["LABB","LABA"]},"schemaVersion":1}"#
        #expect(bytes == Data((expected + "\n").utf8))
        let empty = try MembershipOutput.render(document([]), as: .json)
        #expect(String(decoding: empty, as: UTF8.self).contains(#""members":[]"#))
    }

    @Test(arguments: MembershipOutputFormat.allCases)
    func byteLimitIncludesFinalLF(_ format: MembershipOutputFormat) throws {
        let doc = document([42])
        let bytes = try MembershipOutput.render(doc, as: format)
        #expect(bytes.last == 0x0A)
        #expect(try MembershipOutput.render(doc, as: format, limit: bytes.count) == bytes)
        #expect(throws: MembershipOutput.Failure.tooLarge(limit: bytes.count - 1)) {
            try MembershipOutput.render(doc, as: format, limit: bytes.count - 1)
        }
    }
}
