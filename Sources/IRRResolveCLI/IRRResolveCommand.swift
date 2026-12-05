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

import ArgumentParser
import Foundation
import IRRdClient

// CHANGE: Export only the process entry point to the executable target. IRRdClient
// owns the public Swift API; this target translates CLI arguments and output.
package struct IRRResolveCommand: AsyncParsableCommand {
    package static let configuration = CommandConfiguration(
        commandName: "irrresolve",
        abstract: "Resolve routing registry sets using compact IRRd Whois.",
        version: "0.1.0",
        subcommands: [ASSetCommand.self]
    )

    package init() {}
}

struct ASSetCommand: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "as-set",
        abstract: "List the visible member ASNs of one AS-set, including nested sets."
    )

    @Argument(help: "AS-set name, for example AS-CUSTOMERS.")
    var name: String

    @Flag var format: MembershipOutputFormat = .raw

    @Option(help: "IRRd host to query over plaintext TCP.")
    var host = IRRdSessionConfiguration().host

    @Option(help: "IRRd Whois port.")
    var port = IRRdSessionConfiguration().port

    @Option(help: "Comma-separated sources in priority order; omit to use the server's selection.")
    var sources: String?

    @Option(help: "Connection timeout in seconds.")
    var connectTimeout = 10.0

    @Option(help: "Timeout for each complete IRRd response in seconds.")
    var queryTimeout = 30.0

    mutating func run() async throws {
        let root: ASSetName
        do {
            root = try ASSetName(name)
        } catch {
            throw ValidationError("Expected an AS-set name such as AS-CUSTOMERS.")
        }
        let configuration = try sessionConfiguration()
        do {
            let result = try await IRRdASSetClient(configuration: configuration).resolveASSet(root)
            let payload = try MembershipOutput.render(result, as: format)
            // CHANGE: Finish lookup and rendering before the only stdout write; even a
            // late malformed member must not leave a plausible partial raw/JSON result.
            try FileHandle.standardOutput.write(contentsOf: payload)
        } catch IRRdSessionError.invalidConfiguration(let message) {
            throw ValidationError(SafeDiagnostic(message).description)
        } catch let error as IRRdSessionError {
            throw SafeDiagnostic(error.description)
        }
    }

    func sessionConfiguration() throws -> IRRdSessionConfiguration {
        // Preserve empty fields so malformed lists are rejected, not silently narrowed.
        // The library validates source grammar and negotiates the effective order before querying.
        var config = IRRdSessionConfiguration()
        config.host = host
        config.port = port
        config.sources = sources?.components(separatedBy: ",")
        config.connectTimeout = try Self.duration(seconds: connectTimeout, option: "--connect-timeout")
        config.queryTimeout = try Self.duration(seconds: queryTimeout, option: "--query-timeout")
        return config
    }

    private static func duration(seconds: Double, option: String) throws -> Duration {
        // CHANGE: Validate before converting user text to Duration; an unrepresentable
        // Double must be a usage error, not an overflow trap or a zero-length deadline.
        guard seconds >= 1e-9, seconds < Double(Int64.max) / 1e9 else {
            throw ValidationError("\(option) must be positive and fit in signed 64-bit nanoseconds.")
        }
        return .seconds(seconds)
    }
}

extension MembershipOutputFormat: EnumerableFlag {
    static func name(for value: Self) -> NameSpecification {
        switch value {
        case .raw: .long
        case .json: [.long, .customShort("j")]
        }
    }

    static func help(for value: Self) -> ArgumentHelp? {
        switch value {
        case .raw: "Write one AS-prefixed ASN per line."
        case .json: "Write a JSON object with numeric ASNs and query context."
        }
    }
}

/// Protect the terminal when a server includes untrusted text in a failure reply.
struct SafeDiagnostic: Error, CustomStringConvertible {
    let description: String

    init(_ message: String) {
        // CHANGE: Limit displayed bytes and escape controls, including ANSI and bidi controls.
        // Leave ordinary printable ASCII legible (including spaces in server messages).
        var text = ""
        for scalar in message.unicodeScalars {
            let piece =
                (32...126).contains(scalar.value)
                ? String(scalar)
                : scalar.escaped(asASCII: true)
            guard text.utf8.count + piece.utf8.count <= 253 else {
                text += "..."
                break
            }
            text += piece
        }
        description = text
    }
}
