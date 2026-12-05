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

import IRRResolveCLI

@main
enum IRRResolveMain {
    static func main() async {
        await IRRResolveCommand.main()
    }
}
