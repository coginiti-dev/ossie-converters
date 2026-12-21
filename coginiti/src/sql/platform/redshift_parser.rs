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

//! Parser side of the `redshift` platform: the dialect its model expressions
//! parse with, and how it writes a string literal.

use crate::sqlparser::dialect::{Dialect as ParserDialect, RedshiftSqlDialect};

use super::PlatformDialect;

pub struct RedshiftPlatformDialect {
    parser: RedshiftSqlDialect,
}

impl RedshiftPlatformDialect {
    pub fn new() -> Self {
        Self {
            parser: RedshiftSqlDialect {},
        }
    }
}

impl std::fmt::Debug for RedshiftPlatformDialect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedshiftPlatformDialect").finish()
    }
}

impl ParserDialect for RedshiftPlatformDialect {
    fn is_identifier_start(&self, ch: char) -> bool {
        self.parser.is_identifier_start(ch)
    }

    fn is_identifier_part(&self, ch: char) -> bool {
        self.parser.is_identifier_part(ch)
    }

    fn is_delimited_identifier_start(&self, ch: char) -> bool {
        self.parser.is_delimited_identifier_start(ch)
    }

    fn is_nested_delimited_identifier_start(&self, ch: char) -> bool {
        self.parser.is_nested_delimited_identifier_start(ch)
    }

    fn peek_nested_delimited_identifier_quotes(
        &self,
        chars: std::iter::Peekable<std::str::Chars<'_>>,
    ) -> Option<(char, Option<char>)> {
        self.parser.peek_nested_delimited_identifier_quotes(chars)
    }

    fn supports_string_literal_backslash_escape(&self) -> bool {
        self.parser.supports_string_literal_backslash_escape()
    }
}

impl PlatformDialect for RedshiftPlatformDialect {
    fn quote_string_literal(&self, value: &str) -> String {
        // A plain literal, not an escape-string literal. Redshift honours
        // backslash escapes inside ordinary string literals
        // (`supports_string_literal_backslash_escape`), so the escaping below
        // works without an `E` prefix — and unlike `E'...'`, the result can be
        // parsed back. Normalized domain filters are re-parsed when the
        // predicate is built, and sqlparser's Redshift dialect rejects `E'...'`
        // as an expression, so an `E` prefix here fails at query time.
        let mut literal = String::with_capacity(value.len() + 2);
        literal.push('\'');

        for ch in value.chars() {
            match ch {
                '\\' => literal.push_str(r"\\"),
                '\'' => literal.push_str(r"\'"),
                '\u{8}' => literal.push_str(r"\b"),
                '\u{c}' => literal.push_str(r"\f"),
                '\n' => literal.push_str(r"\n"),
                '\r' => literal.push_str(r"\r"),
                '\t' => literal.push_str(r"\t"),
                ch if ch.is_ascii_control() => {
                    use std::fmt::Write;
                    write!(literal, r"\x{:02x}", ch as u32).expect("writing to string cannot fail");
                }
                _ => literal.push(ch),
            }
        }

        literal.push('\'');
        literal
    }
}
