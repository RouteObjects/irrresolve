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
        version: "0.2.0",
        subcommands: [ASSetCommand.self, RouteSetCommand.self]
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

    @OptionGroup var options: LookupOptions

    func run() async throws {
        let root: ASSetName
        do {
            root = try ASSetName(name)
        } catch {
            throw ValidationError("Expected an AS-set name such as AS-CUSTOMERS.")
        }
        try await options.writeResult { configuration in
            let result = try await IRRdASSetClient(configuration: configuration).resolveASSet(root)
            return try MembershipOutput.render(result, as: options.format)
        }
    }
}

struct RouteSetCommand: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "route-set",
        abstract: "List exact prefixes and RPSL length selectors for one route-set, including nested sets.",
        discussion: "Bare CIDRs match exactly. Choose one output family; the entire IRRd reply is validated."
    )

    @Argument(help: "Route-set name, for example RS-CUSTOMERS.")
    var name: String

    @Flag var family: RouteFamily = .ipv4
    @OptionGroup var options: LookupOptions

    func run() async throws {
        let root: RouteSetName
        do {
            root = try RouteSetName(name)
        } catch {
            throw ValidationError("Expected a route-set name such as RS-CUSTOMERS.")
        }
        try await options.writeResult { configuration in
            // CHANGE: Resolve once, then project the validated reply to the selected family.
            let result = try await IRRdRouteSetClient(configuration: configuration).resolveRouteSet(root)
            let query = QueryContext(host: result.host, port: result.port, sources: result.selectedSources)
            switch family {
            case .ipv4:
                return try RouteSetOutput.render(
                    result.ipv4Selectors, name: result.name.value, query: query, as: options.format)
            case .ipv6:
                return try RouteSetOutput.render(
                    result.ipv6Selectors, name: result.name.value, query: query, as: options.format)
            }
        }
    }
}

enum RouteFamily: EnumerableFlag {
    case ipv4, ipv6

    static func name(for value: Self) -> NameSpecification {
        switch value {
        case .ipv4: .customShort("4")
        case .ipv6: .customShort("6")
        }
    }

    static func help(for value: Self) -> ArgumentHelp? {
        switch value {
        case .ipv4: "Write IPv4 selectors."
        case .ipv6: "Write IPv6 selectors."
        }
    }
}

// CHANGE: Both subcommands share connection options, output flags, and the
// single-write boundary. Only route-set has an address family.
struct LookupOptions: ParsableArguments {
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

    func writeResult(_ lookup: (IRRdSessionConfiguration) async throws -> Data) async throws {
        let configuration = try sessionConfiguration()
        do {
            let payload = try await lookup(configuration)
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
        case .raw: "Write one result per line."
        case .json: "Write a JSON object with results and query context."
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
