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

import CIDR
import Foundation
import Testing

@testable import IRRResolveCLI

@Suite("irrresolve route-set")
struct RouteSetTests {
    private let query = QueryContext(host: "127.0.0.1", port: 4343, sources: ["LABB", "LABA"])

    @Test func defaultsAndExplicitOptions() throws {
        let defaults = try RouteSetCommand.parse(["RS-LAB"])
        #expect(defaults.family == .ipv4)
        #expect(defaults.options.format == .raw)
        #expect(
            try defaults.options.sessionConfiguration() == ASSetCommand.parse(["AS-LAB"]).options.sessionConfiguration()
        )

        let explicit = try RouteSetCommand.parse(["-4", "--raw", "RS-LAB"])
        #expect(explicit.family == .ipv4)
        #expect(explicit.options.format == .raw)
        let ipv6 = try RouteSetCommand.parse([
            "-6", "--json", "--sources", "LABB,LABA", "--query-timeout", "1.5", "RS-LAB",
        ])
        #expect(ipv6.family == .ipv6)
        #expect(ipv6.options.format == .json)
        let config = try ipv6.options.sessionConfiguration()
        #expect(config.sources == ["LABB", "LABA"])
        #expect(config.queryTimeout == .milliseconds(1500))
        #expect(try RouteSetCommand.parse(["-j", "RS-LAB"]).options.format == .json)
    }

    @Test(arguments: [
        [], ["RS-LAB", "RS-SECOND"], ["-4", "-6", "RS-LAB"], ["-6", "-4", "RS-LAB"],
        ["--raw", "--json", "RS-LAB"], ["-j", "--raw", "RS-LAB"], ["-r", "RS-LAB"],
    ])
    func rejectsMalformedArguments(_ args: [String]) {
        #expect(throws: (any Error).self) { try RouteSetCommand.parse(args) }
    }

    @Test func rawDistinguishesBareExactFromSpecificLengths() throws {
        let base = try #require(IPv4Network("192.0.2.0/24"))
        let exact = try #require(base.exactly(24))
        let specific = try #require(base.exactly(28))
        let host = try #require(IPv4Network("192.0.2.1/32"))
        let bytes = try RouteSetOutput.render([exact, specific, host^+], name: "RS-LAB", query: query, as: .raw)
        #expect(bytes == Data("192.0.2.0/24\n192.0.2.0/24^28\n192.0.2.1/32\n".utf8))

        let host6 = try #require(IPv6Network("2001:db8::1/128"))
        let ipv6 = try RouteSetOutput.render([host6^+], name: "RS-LAB", query: query, as: .raw)
        #expect(ipv6 == Data("2001:db8::1/128\n".utf8))
    }

    @Test func jsonPreservesInclusiveBoundsAndSourceOrder() throws {
        let base = try #require(IPv6Network("2001:db8::/48"))
        let range = try #require(base.between(50...51))
        let bytes = try RouteSetOutput.render([range], name: "RS-LAB", query: query, as: .json)
        let expected =
            #"{"family":"ipv6","kind":"route-set","name":"RS-LAB","query":{"host":"127.0.0.1","mode":"server-recursive","port":4343,"sources":["LABB","LABA"]},"schemaVersion":1,"selectors":[{"base":"2001:db8::/48","maxLength":51,"minLength":50}]}"#
        #expect(bytes == Data((expected + "\n").utf8))
    }

    @Test(arguments: MembershipOutputFormat.allCases)
    func byteBudgetIncludesFinalLF(_ format: MembershipOutputFormat) throws {
        let base = try #require(IPv4Network("192.0.2.0/24"))
        let selectors = [base^+]
        let bytes = try RouteSetOutput.render(selectors, name: "RS-LAB", query: query, as: format)
        let bounded = try RouteSetOutput.render(selectors, name: "RS-LAB", query: query, as: format, limit: bytes.count)
        #expect(bounded == bytes)
        #expect(bytes.last == 0x0A)
        #expect(throws: MembershipOutput.Failure.tooLarge(limit: bytes.count - 1)) {
            try RouteSetOutput.render(selectors, name: "RS-LAB", query: query, as: format, limit: bytes.count - 1)
        }
    }
}
