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

/// CLI projection of one family from a fully validated route-set response.
enum RouteSetOutput {
    private struct Document: Encodable {
        struct Selector: Encodable {
            let base: String
            let minLength: Int
            let maxLength: Int
        }

        let schemaVersion = 1
        let kind = "route-set"
        let name: String
        let family: String
        let selectors: [Selector]
        let query: QueryContext
    }

    static func render<Family: IPAddressFamily>(
        _ selectors: [NetworkPrefixRange<Family>],
        name: String,
        query: QueryContext,
        as format: MembershipOutputFormat,
        limit: Int = MembershipOutput.maximumBytes
    ) throws -> Data {
        switch format {
        case .raw:
            return try MembershipOutput.raw(selectors, limit: limit) { selector in
                // CHANGE: A bare CIDR denotes only the base announcement. Even a host
                // selector that swift-cidr describes with ^+ must print as that exact CIDR.
                let exact = selector.upperPrefixLength == selector.network.prefixLength
                return exact ? selector.network.description : selector.description
            }
        case .json:
            let document = Document(
                name: name, family: Family.familyName.lowercased(),
                selectors: selectors.map {
                    Document.Selector(
                        base: $0.network.description,
                        minLength: $0.lowerPrefixLength.intValue,
                        maxLength: $0.upperPrefixLength.intValue)
                },
                query: query)
            return try MembershipOutput.json(document, sources: query.sources, limit: limit)
        }
    }
}
