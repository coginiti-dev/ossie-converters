// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

//! Parser side of the `mssql` platform: the dialect its model expressions
//! parse with, and how it writes a string literal.

use crate::sqlparser::dialect::{Dialect as ParserDialect, MsSqlDialect};

use super::PlatformDialect;

pub struct MsSqlPlatformDialect {
    parser: MsSqlDialect,
}

impl MsSqlPlatformDialect {
    pub fn new() -> Self {
        Self {
            parser: MsSqlDialect {},
        }
    }
}

impl std::fmt::Debug for MsSqlPlatformDialect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MsSqlPlatformDialect").finish()
    }
}

/// Parser side: a deliberate hybrid.
///
/// We delegate identifier lexing (accepting `[bracket]` and `"quoted"`
/// delimited identifiers, `@`/`#` identifier chars) and `CONVERT` argument
/// order to `MsSqlDialect`, but we do NOT delegate
/// `supports_boolean_literals` (raw `MsSqlDialect` returns `false`). Model
/// expressions in shared SMDL metadata contain `TRUE`/`FALSE` literals; with
/// full delegation those would parse as *identifiers* and be misclassified as
/// physical columns. Keeping the trait default (`true`) parses them as
/// literals, and the emission-side boolean rewrites turn them into `1`/`0`.
impl ParserDialect for MsSqlPlatformDialect {
    fn is_identifier_start(&self, ch: char) -> bool {
        self.parser.is_identifier_start(ch)
    }

    fn is_identifier_part(&self, ch: char) -> bool {
        self.parser.is_identifier_part(ch)
    }

    fn is_delimited_identifier_start(&self, ch: char) -> bool {
        self.parser.is_delimited_identifier_start(ch)
    }

    fn convert_type_before_value(&self) -> bool {
        self.parser.convert_type_before_value()
    }

    fn supports_try_convert(&self) -> bool {
        self.parser.supports_try_convert()
    }
}

// T-SQL doubles the single quote and has no backslash escape: a backslash
// is an ordinary character inside a string literal, so the standard
// quoting default is correct.
impl PlatformDialect for MsSqlPlatformDialect {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mssql_parser_dialect_keeps_boolean_literals() {
        // Raw MsSqlDialect disables boolean literals, which would misparse
        // `TRUE` in shared SMDL expressions as an identifier. The hybrid
        // keeps the trait default.
        let dialect = MsSqlPlatformDialect::new();
        assert!(ParserDialect::supports_boolean_literals(&dialect));
        // Bracket-delimited identifiers still lex per MsSqlDialect.
        assert!(ParserDialect::is_delimited_identifier_start(&dialect, '['));
        assert!(ParserDialect::is_delimited_identifier_start(&dialect, '"'));
    }
}
