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

//! The single entry point for parsing bare SQL expression strings — SMDL
//! dimension/measure/filter/relationship expressions and compiler-internal
//! fragments — into sqlparser ASTs.
//!
//! The parser follows two rules:
//!
//! 1. **Expressions are parsed in expression position** (`Parser::parse_expr`),
//!    never wrapped in a synthetic `SELECT {expr} FROM __dummy__` statement.
//!    In SELECT-item position, dialect-specific statement grammar can
//!    reinterpret the input according to statement-level grammar instead of
//!    treating it as a scalar expression. Expression-position parsing avoids
//!    statement grammar and rejects trailing content that the old wrapper
//!    silently truncated (`"a, b"` used to parse as `a`).
//!
//! 2. **The caller selects the parser dialect explicitly**. SQL-layer code
//!    resolves `Metadata.platform` through the regular `SqlPlatform` registry
//!    and passes its standard sqlparser [`Dialect`] into metadata graph
//!    construction. This keeps platform lookup out of the parser and allows
//!    different dialects to be used independently in one process.

use crate::sqlparser::ast::Expr;
use crate::sqlparser::dialect::Dialect;
use crate::sqlparser::parser::Parser;
use crate::sqlparser::tokenizer::Token;

/// Why an expression string could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExpressionParseError {
    /// The input is a wildcard (`*`, `t.*`) — a select item, not a scalar
    /// expression. Callers with a wildcard policy match on this variant.
    NotAnExpression { expr: String },
    /// The tokenizer or parser rejected the input.
    Syntax { expr: String, message: String },
    /// A valid expression was parsed but input continued past it.
    TrailingContent { expr: String, remainder: String },
}

impl std::fmt::Display for ExpressionParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExpressionParseError::NotAnExpression { expr } => {
                write!(f, "'{}' is not a scalar expression", expr)
            }
            ExpressionParseError::Syntax { expr, message } => {
                write!(f, "failed to parse SQL expression '{}': {}", expr, message)
            }
            ExpressionParseError::TrailingContent { expr, remainder } => write!(
                f,
                "failed to parse SQL expression '{}': unexpected trailing content starting at '{}'",
                expr, remainder
            ),
        }
    }
}

impl std::error::Error for ExpressionParseError {}

/// Byte offset within some text, not a global source-map position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ByteOffset(u32);

/// Count of Unicode scalar values within some text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CharOffset(u32);

impl ByteOffset {
    /// Build an offset from a known position. Outside tests the only way to
    /// obtain a `ByteOffset` is the checked conversion from a `CharOffset`.
    #[cfg(test)]
    pub(crate) fn new(value: usize) -> Option<Self> {
        u32::try_from(value).ok().map(ByteOffset)
    }

    pub(crate) fn as_usize(self) -> usize {
        self.0 as usize
    }
}

impl CharOffset {
    fn to_byte_offset(self, text: &str) -> Option<ByteOffset> {
        text.char_indices()
            .nth(self.0 as usize)
            .map(|(byte_offset, _)| ByteOffset(byte_offset as u32))
    }
}

impl ExpressionParseError {
    /// Byte offset of the failing token in the expression string, when the
    /// parser reported one. Used to anchor diagnostics to the exact token
    /// inside the SMDL source value rather than the whole expression.
    pub(crate) fn token_byte_offset(&self) -> Option<ByteOffset> {
        match self {
            ExpressionParseError::Syntax { expr, message } => token_byte_offset_from_parser_error(message, expr),
            ExpressionParseError::NotAnExpression { .. } | ExpressionParseError::TrailingContent { .. } => None,
        }
    }
}

fn token_byte_offset_from_parser_error(message: &str, expr_sql: &str) -> Option<ByteOffset> {
    // Only single-line expressions are handled: downstream span math rejects
    // multi-line values anyway, and a column on a later line would not be an
    // offset into the whole string.
    if number_after(message, "Line: ")? != 1 {
        return None;
    }
    let column = number_after(message, "Column: ")?;
    // sqlparser columns count characters; downstream span math is byte-based,
    // so convert. nth() also bounds-checks: past-the-end columns yield None.
    let char_offset = CharOffset(u32::try_from(column.checked_sub(1)?).ok()?);
    char_offset.to_byte_offset(expr_sql)
}

fn number_after(message: &str, label: &str) -> Option<usize> {
    message
        .split(label)
        .nth(1)?
        .split(|ch: char| !ch.is_ascii_digit())
        .next()?
        .parse::<usize>()
        .ok()
}

/// Parse a bare SQL expression string with the given dialect.
pub(crate) fn parse_expression(expr_sql: &str, dialect: &dyn Dialect) -> Result<Expr, ExpressionParseError> {
    // Wildcards are select items, not scalar expressions. Detect them up
    // front so callers get the dedicated variant regardless of how the
    // dialect's expression parser would react to a bare `*`.
    let trimmed = expr_sql.trim();
    if trimmed == "*" || trimmed.ends_with(".*") {
        return Err(ExpressionParseError::NotAnExpression {
            expr: expr_sql.to_string(),
        });
    }

    let mut parser = Parser::new(dialect)
        .try_with_sql(expr_sql)
        .map_err(|e| ExpressionParseError::Syntax {
            expr: expr_sql.to_string(),
            message: e.to_string(),
        })?;

    let expr = parser.parse_expr().map_err(|e| ExpressionParseError::Syntax {
        expr: expr_sql.to_string(),
        message: e.to_string(),
    })?;

    let next = parser.peek_token();
    if next.token != Token::EOF {
        return Err(ExpressionParseError::TrailingContent {
            expr: expr_sql.to_string(),
            remainder: next.token.to_string(),
        });
    }

    Ok(expr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlparser::ast::BinaryOperator;
    use crate::sqlparser::dialect::GenericDialect;

    #[test]
    fn equality_parses_as_comparison() {
        let expr = parse_expression("status = 'completed'", &GenericDialect {}).unwrap();
        let Expr::BinaryOp { op, .. } = expr else {
            panic!("expected comparison, got: {:?}", expr);
        };
        assert_eq!(op, BinaryOperator::Eq);
    }

    #[test]
    fn compound_condition_root_is_the_boolean_operator() {
        let expr = parse_expression("x = 'a' OR y = 'b'", &GenericDialect {}).unwrap();
        let Expr::BinaryOp { op, .. } = expr else {
            panic!("expected binary op, got: {:?}", expr);
        };
        assert_eq!(op, BinaryOperator::Or);
    }

    #[test]
    fn wildcards_are_not_expressions() {
        for input in ["*", "t.*", "  *  "] {
            let err = parse_expression(input, &GenericDialect {}).unwrap_err();
            assert!(
                matches!(err, ExpressionParseError::NotAnExpression { .. }),
                "{input}: {err}"
            );
        }
    }

    #[test]
    fn trailing_content_is_rejected() {
        // The old SELECT wrapper silently truncated `"a, b"` to `a`.
        for input in ["a, b", "a FROM b", "1; DROP TABLE x"] {
            let err = parse_expression(input, &GenericDialect {}).unwrap_err();
            assert!(
                matches!(err, ExpressionParseError::TrailingContent { .. }),
                "{input}: {err}"
            );
        }
    }

    #[test]
    fn empty_input_is_a_syntax_error() {
        let err = parse_expression("", &GenericDialect {}).unwrap_err();
        assert!(matches!(err, ExpressionParseError::Syntax { .. }), "{err}");
    }

    #[test]
    fn char_offset_converts_to_byte_offset() {
        assert_eq!(CharOffset(4).to_byte_offset("éé + ?"), ByteOffset::new(6));
    }

    #[test]
    fn char_offset_past_end_does_not_convert() {
        assert_eq!(CharOffset(99).to_byte_offset("éé + ?"), None);
    }

    #[test]
    fn syntax_error_token_byte_offset_is_byte_offset_after_multibyte_chars() {
        use crate::sqlparser::dialect::PostgreSqlDialect;

        // sqlparser reports the failing token's column in CHARACTERS, but
        // downstream span math is byte-based. In "éé + ?" the failing `?` is
        // the 6th char but byte 7 (each é is 2 bytes).
        let err = parse_expression("éé + ?", &PostgreSqlDialect {}).expect_err("? must not parse");
        assert_eq!(err.token_byte_offset(), ByteOffset::new(7));
    }
}
