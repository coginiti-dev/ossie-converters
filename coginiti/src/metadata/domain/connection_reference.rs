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

use std::collections::{BTreeMap, BTreeSet};
use std::ops::{ControlFlow, Range};

use crate::sqlparser::ast as SqlAst;
use crate::sqlparser::dialect::Dialect;

use crate::metadata::types::ParameterValueType;
use crate::parsing_common::sql_expression::{self, ExpressionParseError};

pub(crate) const CONNECTION_REFERENCE_NAMESPACE: &str = "connection.params.";

const SENTINEL_PREFIX: char = '\u{E000}';

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DomainFilterSqlError {
    ReservedCharacter,
    InsideQuotedText { reference: String },
    InvalidName { reference: String },
    Unterminated,
    Parse(ExpressionParseError),
    UnsupportedPosition { name: String },
    Unbound { name: String },
}

impl DomainFilterSqlError {
    pub(crate) fn message(&self) -> String {
        match self {
            Self::ReservedCharacter => format!(
                "expression contains the reserved character U+{:04X}",
                u32::from(SENTINEL_PREFIX)
            ),
            Self::InsideQuotedText { reference } => format!(
                "connection parameter reference '{reference}' is inside a quoted string or identifier; \
                 write it outside quotes, where a value can stand"
            ),
            Self::InvalidName { reference } => format!(
                "invalid connection parameter reference '{reference}': a parameter name starts with a \
                 lowercase letter and contains only lowercase letters, digits and '_'"
            ),
            Self::Unterminated => "unterminated connection parameter reference".to_string(),
            Self::Parse(err) => format!("invalid SQL expression: {err}"),
            Self::UnsupportedPosition { name } => format!(
                "connection parameter '{name}' is used where a value cannot stand; use it as an operand, \
                 for example 'entity.field = ${{connection.params.{name}}}'"
            ),
            Self::Unbound { name } => format!("connection parameter '{name}' has no value"),
        }
    }
}

impl std::fmt::Display for DomainFilterSqlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for DomainFilterSqlError {}

pub(crate) fn connection_reference_name(placeholder: &str) -> Option<&str> {
    placeholder.trim().strip_prefix(CONNECTION_REFERENCE_NAMESPACE)
}

pub(crate) fn is_connection_parameter_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|first| first.is_ascii_lowercase())
        && chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
}

pub(crate) fn connection_references(expr: &str) -> BTreeSet<String> {
    placeholders(expr)
        .filter_map(|(_, inner)| connection_reference_name(inner))
        .filter(|name| is_connection_parameter_name(name))
        .map(str::to_string)
        .collect()
}

pub(crate) fn with_neutral_connection_references(expr: &str) -> String {
    let mut result = String::with_capacity(expr.len());
    let mut copied = 0;
    for (range, inner) in placeholders(expr) {
        if connection_reference_name(inner).is_some() {
            result.push_str(&expr[copied..range.start]);
            result.push_str("NULL");
            copied = range.end;
        }
    }
    result.push_str(&expr[copied..]);
    result
}

pub(crate) fn typed_null(value_type: ParameterValueType) -> SqlAst::Expr {
    let data_type = match value_type {
        ParameterValueType::Text => SqlAst::DataType::Varchar(None),
        ParameterValueType::Number => SqlAst::DataType::BigInt(None),
        ParameterValueType::Bool => SqlAst::DataType::Boolean,
    };
    SqlAst::Expr::Cast {
        kind: SqlAst::CastKind::Cast,
        expr: Box::new(SqlAst::Expr::value(SqlAst::Value::Null)),
        data_type,
        format: None,
    }
}

fn placeholders(expr: &str) -> impl Iterator<Item = (Range<usize>, &str)> {
    let mut search_start = 0;
    std::iter::from_fn(move || {
        let start = search_start + expr[search_start..].find("${")?;
        let inner_start = start + 2;
        let end = inner_start + expr[inner_start..].find('}')?;
        search_start = end + 1;
        Some((start..end + 1, &expr[inner_start..end]))
    })
}

#[derive(Debug, Clone)]
struct ConnectionReference {
    name: String,
    range: Range<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quote {
    Single,
    Double,
    Backtick,
}

impl Quote {
    fn opened_by(byte: u8) -> Option<Self> {
        match byte {
            b'\'' => Some(Self::Single),
            b'"' => Some(Self::Double),
            b'`' => Some(Self::Backtick),
            _ => None,
        }
    }

    fn delimiter(self) -> u8 {
        match self {
            Self::Single => b'\'',
            Self::Double => b'"',
            Self::Backtick => b'`',
        }
    }
}

fn scan_references(expr: &str, dialect: &dyn Dialect) -> Result<Vec<ConnectionReference>, DomainFilterSqlError> {
    let bytes = expr.as_bytes();
    let backslash_escapes = dialect.supports_string_literal_backslash_escape();
    let mut references = Vec::new();
    let mut quote: Option<Quote> = None;
    let mut index = 0;

    while index < bytes.len() {
        let byte = bytes[index];

        if byte == b'$' && bytes.get(index + 1) == Some(&b'{') {
            let inner_start = index + 2;
            let Some(end_relative) = expr[inner_start..].find('}') else {
                if connection_reference_name(&expr[inner_start..]).is_some() {
                    return Err(DomainFilterSqlError::Unterminated);
                }
                index += 1;
                continue;
            };
            let end = inner_start + end_relative;
            if let Some(name) = connection_reference_name(&expr[inner_start..end]) {
                let reference = expr[index..=end].to_string();
                if quote.is_some() {
                    return Err(DomainFilterSqlError::InsideQuotedText { reference });
                }
                if !is_connection_parameter_name(name) {
                    return Err(DomainFilterSqlError::InvalidName { reference });
                }
                references.push(ConnectionReference {
                    name: name.to_string(),
                    range: index..end + 1,
                });
                index = end + 1;
                continue;
            }
            index += 1;
            continue;
        }

        match quote {
            None => quote = Quote::opened_by(byte),
            Some(Quote::Single) if backslash_escapes && byte == b'\\' => index += 1,
            Some(open) if byte == open.delimiter() => {
                if bytes.get(index + 1) == Some(&open.delimiter()) {
                    index += 1;
                } else {
                    quote = None;
                }
            }
            Some(_) => {}
        }
        index += 1;
    }

    Ok(references)
}

fn sentinel_literal(name: &str) -> String {
    format!("'{SENTINEL_PREFIX}{name}'")
}

fn with_sentinels(expr: &str, references: &[ConnectionReference]) -> String {
    let mut result = String::with_capacity(expr.len());
    let mut copied = 0;
    for reference in references {
        result.push_str(&expr[copied..reference.range.start]);
        result.push_str(&sentinel_literal(&reference.name));
        copied = reference.range.end;
    }
    result.push_str(&expr[copied..]);
    result
}

fn restore_references(text: &str, names: &BTreeSet<String>) -> String {
    names.iter().fold(text.to_string(), |restored, name| {
        let reference = format!("${{{CONNECTION_REFERENCE_NAMESPACE}{name}}}");
        restored
            .replace(&sentinel_literal(name), &reference)
            .replace(&format!("{SENTINEL_PREFIX}{name}"), &reference)
    })
}

fn restore_parse_error(err: ExpressionParseError, authored: &str, names: &BTreeSet<String>) -> ExpressionParseError {
    match err {
        ExpressionParseError::NotAnExpression { .. } => ExpressionParseError::NotAnExpression {
            expr: authored.to_string(),
        },
        ExpressionParseError::Syntax { message, .. } => ExpressionParseError::Syntax {
            expr: authored.to_string(),
            message: restore_references(&message, names),
        },
        ExpressionParseError::TrailingContent { remainder, .. } => ExpressionParseError::TrailingContent {
            expr: authored.to_string(),
            remainder: restore_references(&remainder, names),
        },
    }
}

#[derive(Debug, Clone)]
pub(crate) struct DomainFilterSql {
    ast: SqlAst::Expr,
    references: Vec<String>,
    connection_params: BTreeSet<String>,
}

impl DomainFilterSql {
    pub(crate) fn parse(expr: &str, dialect: &dyn Dialect) -> Result<Self, DomainFilterSqlError> {
        if expr.contains(SENTINEL_PREFIX) {
            return Err(DomainFilterSqlError::ReservedCharacter);
        }

        let references = scan_references(expr, dialect)?;
        let connection_params = references
            .iter()
            .map(|reference| reference.name.clone())
            .collect::<BTreeSet<_>>();
        let ast = if references.is_empty() {
            sql_expression::parse_expression(expr, dialect).map_err(DomainFilterSqlError::Parse)?
        } else {
            sql_expression::parse_expression(&with_sentinels(expr, &references), dialect)
                .map_err(|err| DomainFilterSqlError::Parse(restore_parse_error(err, expr, &connection_params)))?
        };

        Ok(Self {
            ast,
            references: references.into_iter().map(|reference| reference.name).collect(),
            connection_params,
        })
    }

    pub(crate) fn connection_params(&self) -> &BTreeSet<String> {
        &self.connection_params
    }

    pub(crate) fn bind(
        self,
        stand_in: impl Fn(&str) -> Option<SqlAst::Expr>,
    ) -> Result<SqlAst::Expr, DomainFilterSqlError> {
        let mut ast = self.ast;
        if self.references.is_empty() {
            return Ok(ast);
        }

        let mut replaced: BTreeMap<String, usize> = BTreeMap::new();
        let outcome = SqlAst::visit_expressions_mut(&mut ast, |expr| {
            let SqlAst::Expr::Value(SqlAst::ValueWithSpan {
                value: SqlAst::Value::SingleQuotedString(content),
                ..
            }) = expr
            else {
                return ControlFlow::Continue(());
            };
            let Some(name) = content.strip_prefix(SENTINEL_PREFIX).map(str::to_string) else {
                return ControlFlow::Continue(());
            };
            let Some(value) = stand_in(&name) else {
                return ControlFlow::Break(DomainFilterSqlError::Unbound { name });
            };
            *expr = value;
            *replaced.entry(name).or_default() += 1;
            ControlFlow::Continue(())
        });
        if let ControlFlow::Break(err) = outcome {
            return Err(err);
        }

        let mut expected: BTreeMap<&str, usize> = BTreeMap::new();
        for name in &self.references {
            *expected.entry(name.as_str()).or_default() += 1;
        }
        if let Some((name, _)) = expected
            .into_iter()
            .find(|(name, count)| replaced.get(*name) != Some(count))
        {
            return Err(DomainFilterSqlError::UnsupportedPosition { name: name.to_string() });
        }

        Ok(ast)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlparser::dialect::{BigQueryDialect, GenericDialect, PostgreSqlDialect};

    fn value_node(text: &str) -> SqlAst::Expr {
        SqlAst::Expr::value(SqlAst::Value::Number(text.to_string(), false))
    }

    fn bind_with(expr: &str, stand_in: impl Fn(&str) -> Option<SqlAst::Expr>) -> Result<String, DomainFilterSqlError> {
        DomainFilterSql::parse(expr, &GenericDialect {})?
            .bind(stand_in)
            .map(|ast| ast.to_string())
    }

    #[test]
    fn parse_records_the_parameters_a_filter_reads() {
        let cases: &[(&str, &[&str])] = &[
            ("orders.status = 'open'", &[]),
            ("orders.user_id = ${connection.params.user_id}", &["user_id"]),
            (
                "orders.user_id = ${connection.params.user_id} OR orders.owner_id = ${connection.params.user_id}",
                &["user_id"],
            ),
            (
                "orders.user_id = ${ connection.params.user_id } AND orders.region = ${connection.params.region}",
                &["region", "user_id"],
            ),
        ];

        for (expr, expected) in cases {
            let parsed = DomainFilterSql::parse(expr, &GenericDialect {}).unwrap();
            let expected = expected.iter().map(|name| name.to_string()).collect::<BTreeSet<_>>();
            assert_eq!(parsed.connection_params(), &expected, "{expr}");
        }
    }

    #[test]
    fn bind_puts_the_same_value_into_every_reference() {
        let sql = bind_with(
            "orders.user_id = ${connection.params.user_id} OR orders.owner_id = ${connection.params.user_id}",
            |_| Some(value_node("42")),
        )
        .unwrap();

        assert_eq!(sql, "orders.user_id = 42 OR orders.owner_id = 42");
    }

    #[test]
    fn bind_with_typed_nulls_gives_a_typed_operand_per_parameter_type() {
        let cases = [
            (ParameterValueType::Text, "orders.code = CAST(NULL AS VARCHAR)"),
            (ParameterValueType::Number, "orders.code = CAST(NULL AS BIGINT)"),
            (ParameterValueType::Bool, "orders.code = CAST(NULL AS BOOLEAN)"),
        ];

        for (value_type, expected) in cases {
            let sql = bind_with("orders.code = ${connection.params.code}", |_| {
                Some(typed_null(value_type))
            })
            .unwrap();
            assert_eq!(sql, expected, "{value_type}");
        }
    }

    #[test]
    fn a_filter_without_references_parses_as_written() {
        let sql = bind_with("orders.status = 'open' AND orders.amount > 10", |_| None).unwrap();

        assert_eq!(sql, "orders.status = 'open' AND orders.amount > 10");
    }

    #[test]
    fn refusals_name_the_reason() {
        let cases = [
            (
                "orders.note = 'x ${connection.params.user_id}'",
                "connection parameter reference '${connection.params.user_id}' is inside a quoted string or \
                 identifier; write it outside quotes, where a value can stand",
            ),
            (
                "\"${connection.params.user_id}\" = 1",
                "connection parameter reference '${connection.params.user_id}' is inside a quoted string or \
                 identifier; write it outside quotes, where a value can stand",
            ),
            (
                "orders.user_id = ${connection.params.UserId}",
                "invalid connection parameter reference '${connection.params.UserId}': a parameter name starts \
                 with a lowercase letter and contains only lowercase letters, digits and '_'",
            ),
            (
                "orders.user_id = ${connection.params.1user}",
                "invalid connection parameter reference '${connection.params.1user}': a parameter name starts \
                 with a lowercase letter and contains only lowercase letters, digits and '_'",
            ),
            (
                "orders.user_id = ${connection.params.user_id",
                "unterminated connection parameter reference",
            ),
            (
                "orders.note = '\u{E000}user_id'",
                "expression contains the reserved character U+E000",
            ),
            (
                "orders.user_id = = ${connection.params.user_id}",
                "invalid SQL expression: failed to parse SQL expression 'orders.user_id = = \
                 ${connection.params.user_id}': sql parser error: Expected: an expression, found: = at Line: 1, \
                 Column: 18",
            ),
        ];

        for (expr, expected) in cases {
            let err = DomainFilterSql::parse(expr, &GenericDialect {}).unwrap_err();
            assert_eq!(err.message(), expected, "{expr}");
        }
    }

    #[test]
    fn a_reference_where_no_value_can_stand_is_refused() {
        let err = bind_with("orders.day = DATE ${connection.params.day}", |_| Some(value_node("1"))).unwrap_err();

        assert_eq!(
            err.message(),
            "connection parameter 'day' is used where a value cannot stand; use it as an operand, for example \
             'entity.field = ${connection.params.day}'"
        );
    }

    #[test]
    fn a_reference_without_a_stand_in_is_refused() {
        let err = bind_with("orders.user_id = ${connection.params.user_id}", |_| None).unwrap_err();

        assert_eq!(err.message(), "connection parameter 'user_id' has no value");
    }

    #[test]
    fn quote_tracking_follows_the_dialect_escape_rules() {
        let standard = DomainFilterSql::parse(
            "orders.note = 'it''s' AND orders.user_id = ${connection.params.user_id}",
            &PostgreSqlDialect {},
        )
        .unwrap();
        let backslash = DomainFilterSql::parse(
            r"orders.note = 'it\'s' AND orders.user_id = ${connection.params.user_id}",
            &BigQueryDialect {},
        )
        .unwrap();

        assert_eq!(standard.connection_params(), &BTreeSet::from(["user_id".to_string()]));
        assert_eq!(backslash.connection_params(), &BTreeSet::from(["user_id".to_string()]));
    }

    #[test]
    fn lenient_helpers_see_every_reference() {
        let expr = "a.x = ${connection.params.user_id} AND a.y = '${connection.params.note}' AND a.z = ${region}";

        assert_eq!(
            connection_references(expr),
            BTreeSet::from(["note".to_string(), "user_id".to_string()])
        );
        assert_eq!(
            with_neutral_connection_references(expr),
            "a.x = NULL AND a.y = 'NULL' AND a.z = ${region}"
        );
    }
}
