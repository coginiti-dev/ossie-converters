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

//! Parser side of the `bigquery` platform: the dialect its model expressions
//! parse with, and how it writes a string literal.

use crate::sqlparser::ast::Statement;
use crate::sqlparser::dialect::{BigQueryDialect as ParserBigQueryDialect, Dialect as ParserDialect};
use crate::sqlparser::parser::{Parser, ParserError};

use super::PlatformDialect;

pub struct BigQueryPlatformDialect {
    parser: ParserBigQueryDialect,
}

impl BigQueryPlatformDialect {
    pub fn new() -> Self {
        Self {
            parser: ParserBigQueryDialect {},
        }
    }
}

impl std::fmt::Debug for BigQueryPlatformDialect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BigQueryPlatformDialect").finish()
    }
}

impl ParserDialect for BigQueryPlatformDialect {
    fn parse_statement(&self, parser: &mut Parser) -> Option<std::result::Result<Statement, ParserError>> {
        self.parser.parse_statement(parser)
    }

    fn is_delimited_identifier_start(&self, ch: char) -> bool {
        self.parser.is_delimited_identifier_start(ch)
    }

    fn supports_projection_trailing_commas(&self) -> bool {
        self.parser.supports_projection_trailing_commas()
    }

    fn supports_column_definition_trailing_commas(&self) -> bool {
        self.parser.supports_column_definition_trailing_commas()
    }

    fn is_identifier_start(&self, ch: char) -> bool {
        self.parser.is_identifier_start(ch)
    }

    fn is_identifier_part(&self, ch: char) -> bool {
        self.parser.is_identifier_part(ch)
    }

    fn supports_triple_quoted_string(&self) -> bool {
        self.parser.supports_triple_quoted_string()
    }

    fn supports_window_function_null_treatment_arg(&self) -> bool {
        self.parser.supports_window_function_null_treatment_arg()
    }

    fn supports_string_literal_backslash_escape(&self) -> bool {
        self.parser.supports_string_literal_backslash_escape()
    }

    fn supports_window_clause_named_window_reference(&self) -> bool {
        self.parser.supports_window_clause_named_window_reference()
    }

    fn supports_parenthesized_set_variables(&self) -> bool {
        self.parser.supports_parenthesized_set_variables()
    }

    fn supports_select_wildcard_except(&self) -> bool {
        self.parser.supports_select_wildcard_except()
    }

    fn require_interval_qualifier(&self) -> bool {
        self.parser.require_interval_qualifier()
    }

    fn supports_struct_literal(&self) -> bool {
        self.parser.supports_struct_literal()
    }

    fn supports_select_expr_star(&self) -> bool {
        self.parser.supports_select_expr_star()
    }

    fn supports_execute_immediate(&self) -> bool {
        self.parser.supports_execute_immediate()
    }

    fn supports_timestamp_versioning(&self) -> bool {
        self.parser.supports_timestamp_versioning()
    }

    fn supports_group_by_expr(&self) -> bool {
        self.parser.supports_group_by_expr()
    }

    fn is_column_alias(&self, kw: &crate::sqlparser::keywords::Keyword, parser: &mut Parser) -> bool {
        self.parser.is_column_alias(kw, parser)
    }
}

impl PlatformDialect for BigQueryPlatformDialect {
    fn quote_string_literal(&self, value: &str) -> String {
        format!("'{}'", escape_string(value))
    }
}

// Return escaped content, without delimiters. BigQuery reads `''` as two
// adjacent literals, so a quote is always backslash-escaped. sqlparser keeps a
// backslash-escaped quote as is when it formats a SingleQuotedString.
pub(super) fn escape_string(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());

    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str(r"\\"),
            '\'' => escaped.push_str(r"\'"),
            '\u{7}' => escaped.push_str(r"\a"),
            '\u{8}' => escaped.push_str(r"\b"),
            '\u{c}' => escaped.push_str(r"\f"),
            '\n' => escaped.push_str(r"\n"),
            '\r' => escaped.push_str(r"\r"),
            '\t' => escaped.push_str(r"\t"),
            '\u{b}' => escaped.push_str(r"\v"),
            ch if ch.is_ascii_control() => {
                use std::fmt::Write;
                write!(escaped, r"\x{:02x}", ch as u32).expect("writing to string cannot fail");
            }
            _ => escaped.push(ch),
        }
    }

    escaped
}
