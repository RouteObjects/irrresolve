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

import Testing

@testable import IRRResolveCLI

@Suite("irrresolve as-set argument contract")
struct CommandTests {
    @Test
    func defaultsAndEndpointOverrides() throws {
        let defaults = try ASSetCommand.parse(["AS-LAB"])
        #expect(defaults.options.format == .raw)
        let defaultConfig = try defaults.options.sessionConfiguration()
        #expect(defaultConfig.host == "rr.ntt.net")
        #expect(defaultConfig.port == 43)
        #expect(defaultConfig.sources == nil)
        #expect(defaultConfig.connectTimeout == .seconds(10))
        #expect(defaultConfig.queryTimeout == .seconds(30))

        let command = try ASSetCommand.parse([
            "--host", "127.0.0.1", "--port", "4343", "--sources", "LABA,LABB",
            "--connect-timeout", "0.5", "--query-timeout", "1.5", "AS-LAB",
        ])
        let config = try command.options.sessionConfiguration()
        #expect(config.host == "127.0.0.1")
        #expect(config.port == 4343)
        #expect(config.sources == ["LABA", "LABB"])
        #expect(config.connectTimeout == .milliseconds(500))
        #expect(config.queryTimeout == .milliseconds(1500))
    }

    @Test(arguments: ["--json", "-j"])
    func jsonAliases(_ flag: String) throws {
        #expect(try ASSetCommand.parse([flag, "AS-LAB"]).options.format == .json)
    }

    @Test(arguments: [
        [], ["AS-LAB", "AS-CHILD"], ["--raw", "--json", "AS-LAB"],
        ["-j", "--raw", "AS-LAB"], ["-6", "AS-LAB"],
    ])
    func rejectsMalformedArguments(_ args: [String]) {
        #expect(throws: (any Error).self) { try ASSetCommand.parse(args) }
    }

    @Test(arguments: ["0", "-1", "nan", "inf", "1e100", "1e-12"])
    func rejectsUnrepresentableTimeouts(_ value: String) {
        #expect(throws: (any Error).self) {
            try ASSetCommand.parse(["--query-timeout=\(value)", "AS-LAB"]).options.sessionConfiguration()
        }
    }

    @Test
    func boundedTerminalDiagnostics() {
        let rendered = SafeDiagnostic("F \u{1B}[31m\u{202E}" + String(repeating: "X", count: 1000)).description
        #expect(rendered.utf8.count <= 256)
        #expect(rendered.hasSuffix("..."))
        #expect(rendered.utf8.allSatisfy { (32...126).contains($0) })
    }
}
