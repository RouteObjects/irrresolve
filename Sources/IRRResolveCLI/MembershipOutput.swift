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
import IRRdClient

enum MembershipOutputFormat: CaseIterable, Sendable {
    case raw, json
}

/// The server and ordered sources for one lookup, not per-member provenance.
struct QueryContext: Encodable {
    let host: String
    let port: Int
    let sources: [String]
    let mode = "server-recursive"
}

/// The CLI's JSON schema, not a second model for resolving AS-sets.
struct MembershipDocument: Encodable {
    let schemaVersion = 1
    let kind = "as-set"
    let name: String
    let members: [UInt32]
    let query: QueryContext
}

enum MembershipOutput {
    enum Failure: Error, Equatable, CustomStringConvertible {
        case tooLarge(limit: Int)

        var description: String {
            switch self {
            case .tooLarge(let limit): "Membership output exceeds the \(limit)-byte limit."
            }
        }
    }

    static let maximumBytes = 16 * 1024 * 1024

    static func render(_ result: ASSetResolution, as format: MembershipOutputFormat) throws -> Data {
        // CHANGE: Preserve the library's numeric order and source priority as returned.
        // Only the CLI decides how to spell members and expose the query context.
        let document = MembershipDocument(
            name: result.name.value, members: result.members.map(\.rawValue),
            query: .init(host: result.host, port: result.port, sources: result.selectedSources))
        return try render(document, as: format)
    }

    static func render(
        _ document: MembershipDocument, as format: MembershipOutputFormat, limit: Int = maximumBytes
    ) throws -> Data {
        switch format {
        case .raw: try raw(document.members, limit: limit) { "AS\($0)" }
        case .json: try json(document, sources: document.query.sources, limit: limit)
        }
    }

    // CHANGE: Both commands enforce the same byte budget, including the final LF.
    static func raw<Member>(_ members: [Member], limit: Int, line: (Member) -> String) throws -> Data {
        var data = Data()
        for member in members {
            let bytes = line(member).utf8
            guard limit > data.count, bytes.count < limit - data.count else { throw Failure.tooLarge(limit: limit) }
            data.append(contentsOf: bytes)
            data.append(0x0A)
        }
        return data
    }

    static func json(_ document: some Encodable, sources: [String], limit: Int) throws -> Data {
        // CHANGE: A server-selected source list may outgrow the output budget on its
        // own. Reject it before asking Foundation to allocate the complete JSON buffer.
        var remaining = limit
        for source in sources {
            let bytes = source.utf8.count
            guard remaining >= 3, bytes <= remaining - 3 else { throw Failure.tooLarge(limit: limit) }
            remaining -= bytes + 3  // Quotes and a separator (or the closing bracket).
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        var data = try encoder.encode(document)
        guard data.count < limit else { throw Failure.tooLarge(limit: limit) }
        data.append(0x0A)
        return data
    }
}
