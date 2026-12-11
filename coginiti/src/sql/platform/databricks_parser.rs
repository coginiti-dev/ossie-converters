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

//! Parser side of the `databricks` platform: the dialect its model expressions
//! parse with, and how it writes a string literal.

use crate::sqlparser::{
    ast::{self},
    dialect::{DatabricksDialect, Dialect as ParserDialect},
    parser::{Parser, ParserError},
    tokenizer::Token,
};

use super::PlatformDialect;

pub struct DatabricksPlatformDialect {
    parser: DatabricksDialect,
}

impl DatabricksPlatformDialect {
    pub fn new() -> Self {
        Self {
            parser: DatabricksDialect,
        }
    }
}

impl std::fmt::Debug for DatabricksPlatformDialect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabricksPlatformDialect").finish()
    }
}

impl ParserDialect for DatabricksPlatformDialect {
    fn dialect(&self) -> std::any::TypeId {
        self.parser.dialect()
    }

    fn is_identifier_start(&self, ch: char) -> bool {
        self.parser.is_identifier_start(ch)
    }

    fn is_identifier_part(&self, ch: char) -> bool {
        self.parser.is_identifier_part(ch)
    }

    fn is_delimited_identifier_start(&self, ch: char) -> bool {
        self.parser.is_delimited_identifier_start(ch)
    }

    fn supports_filter_during_aggregation(&self) -> bool {
        self.parser.supports_filter_during_aggregation()
    }

    fn supports_group_by_expr(&self) -> bool {
        self.parser.supports_group_by_expr()
    }

    fn supports_lambda_functions(&self) -> bool {
        self.parser.supports_lambda_functions()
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

    fn supports_string_literal_backslash_escape(&self) -> bool {
        true
    }

    fn ignores_wildcard_escapes(&self) -> bool {
        true
    }

    fn parse_prefix(&self, parser: &mut Parser) -> Option<Result<ast::Expr, ParserError>> {
        let prefix = parser.peek_token();
        let next = parser.peek_nth_token(1);
        if matches!(&prefix.token, Token::Word(word) if word.quote_style.is_none() && word.value.eq_ignore_ascii_case("r"))
            && matches!(next.token, Token::SingleQuotedString(_) | Token::DoubleQuotedString(_))
            && prefix.span.end == next.span.start
        {
            return Some(Err(ParserError::ParserError(
                "Raw string literals are not supported by the Databricks semantic dialect".into(),
            )));
        }
        self.parser.parse_prefix(parser)
    }
}

impl PlatformDialect for DatabricksPlatformDialect {
    fn quote_string_literal(&self, value: &str) -> String {
        format!("'{}'", escape_string(value))
    }
}

// Return escaped content, without delimiters. sqlparser preserves backslash-escaped
// quotes when formatting SingleQuotedString, so this also handles consecutive quotes.
pub(super) fn escape_string(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str(r"\\"),
            '\'' => escaped.push_str(r"\'"),
            '\n' => escaped.push_str(r"\n"),
            '\r' => escaped.push_str(r"\r"),
            '\t' => escaped.push_str(r"\t"),
            '\0' => escaped.push_str(r"\0"),
            '\u{8}' => escaped.push_str(r"\b"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlparser::parser::Parser;

    #[test]
    fn native_values_uses_the_wrapped_databricks_grammar() {
        let dialect = DatabricksPlatformDialect::new();
        let sql = "SELECT * FROM VALUES (1, 'first'), (2, 'second') AS t(id, value)";
        let parsed = Parser::parse_sql(&dialect, sql).unwrap();
        let native = Parser::parse_sql(&DatabricksDialect, sql).unwrap();
        assert_eq!(parsed, native);
    }

    #[test]
    fn raw_prefix_rejection_preserves_identifiers_aliases_and_comments() {
        let dialect = DatabricksPlatformDialect::new();
        for sql in ["SELECT r'\\n'", "SELECT R'abc'", "SELECT r\"abc\""] {
            let error = Parser::parse_sql(&dialect, sql).unwrap_err();
            assert!(error.to_string().contains("Raw string literals"), "{sql}: {error}");
        }
        for sql in [
            "SELECT r FROM t",
            "SELECT r 'alias' FROM t",
            "SELECT r/* comment */'alias' FROM t",
            "SELECT 'r'",
            "SELECT `r` FROM t",
        ] {
            Parser::parse_sql(&dialect, sql).unwrap_or_else(|error| panic!("{sql}: {error}"));
        }
    }
}
