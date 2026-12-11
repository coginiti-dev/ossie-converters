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

//! The portable form of an exported expression: Ossie's `OSSIE_SQL_2026`
//! (`core-spec/expression_language.md`), written to an expression's `sql`
//! key.
//!
//! An expression is portable when every node it uses means the same on every
//! engine. The check is an allowlist: anything it does not name keeps the
//! expression out of `sql`, and the dialect entries carry it alone. Left out
//! although the language has them:
//! - `/`: Ossie divides exactly, several platforms truncate integer operands;
//! - `AVG`: the arithmetic mean in Ossie, truncated over an integer column on
//!   SQL Server and Db2;
//! - a cast to an integer type, which SQL Server truncates and others round,
//!   and to `DECIMAL` without a scale, `VARCHAR` without a length (30 on
//!   SQL Server) and `FLOAT` (single precision on MySQL), whose defaults
//!   differ by engine;
//! - `%`, `ROUND`, `TRUNC`, `LOG`: results or argument order differ by engine;
//! - window functions, `WITHIN GROUP`, `||`, date and string functions;
//! - `x::type` and quoting other than `"`, which are not Ossie syntax;
//! - a string literal with a backslash, whose escaping differs by engine.

use crate::sqlparser::ast::{
    self as SqlAst, BinaryOperator, CastKind, DataType, ExactNumberInfo, FunctionArg, FunctionArgExpr,
    FunctionArguments, UnaryOperator, Value,
};
use crate::sqlparser::dialect::Dialect;
use std::ops::ControlFlow;

use crate::parsing_common::sql_expression::parse_expression;

/// Aggregates; the only functions that take `DISTINCT`, `*` and `FILTER`.
const AGGREGATES: [&str; 5] = ["SUM", "COUNT", "MIN", "MAX", "MEDIAN"];

const SCALARS: [&str; 5] = ["COALESCE", "NULLIF", "ABS", "FLOOR", "CEIL"];

/// The expression in `OSSIE_SQL_2026`, or `None` when it is not portable.
/// The text is rendered from the checked syntax tree.
pub(crate) fn portable_sql(expr_sql: &str, dialect: &dyn Dialect) -> Option<String> {
    use crate::sqlparser::ast::visit_expressions;
    let expr = parse_expression(expr_sql, dialect).ok()?;
    let outcome = visit_expressions(&expr, |node: &SqlAst::Expr| match portable_node(node) {
        true => ControlFlow::Continue(()),
        false => ControlFlow::Break(()),
    });
    outcome.is_continue().then(|| expr.to_string())
}

/// Whether one node is portable; its child expressions are visited apart.
fn portable_node(node: &SqlAst::Expr) -> bool {
    match node {
        SqlAst::Expr::Identifier(ident) => portable_ident(ident),
        SqlAst::Expr::CompoundIdentifier(parts) => parts.len() == 2 && parts.iter().all(portable_ident),
        SqlAst::Expr::Value(value) => match &value.value {
            Value::Number(..) | Value::Boolean(_) | Value::Null => true,
            Value::SingleQuotedString(text) => !text.contains('\\'),
            _ => false,
        },
        SqlAst::Expr::BinaryOp { op, .. } => matches!(
            op,
            BinaryOperator::Plus
                | BinaryOperator::Minus
                | BinaryOperator::Multiply
                | BinaryOperator::Eq
                | BinaryOperator::NotEq
                | BinaryOperator::Lt
                | BinaryOperator::LtEq
                | BinaryOperator::Gt
                | BinaryOperator::GtEq
                | BinaryOperator::And
                | BinaryOperator::Or
        ),
        SqlAst::Expr::UnaryOp { op, .. } => {
            matches!(op, UnaryOperator::Plus | UnaryOperator::Minus | UnaryOperator::Not)
        }
        SqlAst::Expr::Nested(_)
        | SqlAst::Expr::IsNull(_)
        | SqlAst::Expr::IsNotNull(_)
        | SqlAst::Expr::IsDistinctFrom(..)
        | SqlAst::Expr::IsNotDistinctFrom(..)
        | SqlAst::Expr::Between { .. }
        | SqlAst::Expr::Case { .. } => true,
        SqlAst::Expr::InList { list, .. } => !list.is_empty(),
        SqlAst::Expr::Like { any, escape_char, .. } | SqlAst::Expr::ILike { any, escape_char, .. } => {
            !any && escape_char.is_none()
        }
        SqlAst::Expr::Cast {
            kind: CastKind::Cast,
            data_type,
            format: None,
            ..
        } => portable_type(data_type),
        SqlAst::Expr::Function(function) => portable_function(function),
        _ => false,
    }
}

/// A regular identifier (a letter or `_`, then letters, digits and `_`) or a
/// double-quoted one. Some parsers read `@name` as an identifier.
fn portable_ident(ident: &SqlAst::Ident) -> bool {
    match ident.quote_style {
        Some('"') => true,
        Some(_) => false,
        None => {
            let mut chars = ident.value.chars();
            chars.next().is_some_and(|first| first.is_alphabetic() || first == '_')
                && chars.all(|c| c.is_alphanumeric() || c == '_')
        }
    }
}

fn portable_type(data_type: &DataType) -> bool {
    matches!(
        data_type,
        DataType::Varchar(Some(_))
            | DataType::String(Some(_))
            | DataType::Decimal(ExactNumberInfo::PrecisionAndScale(..))
            | DataType::Numeric(ExactNumberInfo::PrecisionAndScale(..))
            | DataType::Double(_)
            | DataType::Boolean
            | DataType::Date
    )
}

fn portable_function(function: &SqlAst::Function) -> bool {
    let [SqlAst::ObjectNamePart::Identifier(name)] = function.name.0.as_slice() else {
        return false;
    };
    let name = name.value.to_ascii_uppercase();
    let aggregate = AGGREGATES.contains(&name.as_str());
    if !aggregate && !SCALARS.contains(&name.as_str()) {
        return false;
    }
    if function.uses_odbc_syntax
        || !matches!(function.parameters, FunctionArguments::None)
        || function.null_treatment.is_some()
        || function.over.is_some()
        || !function.within_group.is_empty()
        || (function.filter.is_some() && !aggregate)
    {
        return false;
    }
    let FunctionArguments::List(list) = &function.args else {
        return false;
    };
    if !list.clauses.is_empty() {
        return false;
    }
    if list.duplicate_treatment.is_some() && !matches!(name.as_str(), "SUM" | "COUNT") {
        return false;
    }
    list.args.iter().all(|argument| match argument {
        FunctionArg::Unnamed(FunctionArgExpr::Expr(_)) => true,
        FunctionArg::Unnamed(FunctionArgExpr::Wildcard) => name == "COUNT",
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlparser::dialect::{GenericDialect, SnowflakeDialect};

    #[test]
    fn writes_a_portable_expression_from_its_syntax_tree() {
        let cases = [
            ("SUM(amount)", "SUM(amount)"),
            ("count(*)", "count(*)"),
            (
                "COUNT(DISTINCT orders.customer_id)",
                "COUNT(DISTINCT orders.customer_id)",
            ),
            ("SUM(source.amount)", "SUM(source.amount)"),
            (
                "SUM(amount) FILTER (WHERE status = 'completed')",
                "SUM(amount) FILTER (WHERE status = 'completed')",
            ),
            (
                "SUM(CASE WHEN status = 'x' THEN amount END)",
                "SUM(CASE WHEN status = 'x' THEN amount END)",
            ),
            ("CAST(x AS DECIMAL(10, 2))", "CAST(x AS DECIMAL(10,2))"),
            ("CAST(x AS VARCHAR(20))", "CAST(x AS VARCHAR(20))"),
            ("COALESCE(a, b, 0) * -1", "COALESCE(a, b, 0) * -1"),
            (
                "x BETWEEN 1 AND 10 AND y NOT IN ('a', 'b')",
                "x BETWEEN 1 AND 10 AND y NOT IN ('a', 'b')",
            ),
            (
                "a IS NOT DISTINCT FROM b OR c IS NULL",
                "a IS NOT DISTINCT FROM b OR c IS NULL",
            ),
            ("\"Order Date\" >= DATE_COLUMN", "\"Order Date\" >= DATE_COLUMN"),
            ("NOT str LIKE 'a%'", "NOT str LIKE 'a%'"),
        ];
        for (sql, expected) in cases {
            assert_eq!(
                portable_sql(sql, &GenericDialect {}).as_deref(),
                Some(expected),
                "{sql}"
            );
        }
    }

    #[test]
    fn keeps_an_engine_dependent_expression_out() {
        let cases = [
            // engines disagree on the result
            "SUM(a) / COUNT(b)",
            "AVG(quantity)",
            "x % 2",
            "ROUND(x, 2)",
            "LOG(2, x)",
            // syntax or semantics outside the allowlist
            "SUM(amount) OVER (PARTITION BY region)",
            "PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY x)",
            "first_name || last_name",
            "DATEADD(day, 7, order_date)",
            "TRY_CAST(x AS INTEGER)",
            "CAST(x AS TIMESTAMP)",
            "CAST(x AS INT)",
            "CAST(x AS BIGINT)",
            "CAST(x AS DECIMAL)",
            "CAST(x AS NUMERIC(10))",
            "CAST(x AS VARCHAR)",
            "CAST(x AS FLOAT)",
            "MAX(DISTINCT x)",
            "COUNT(t.*)",
            "COALESCE(x, 0) FILTER (WHERE y)",
            "'a\\b'",
            "x LIKE 'a!%' ESCAPE '!'",
            "schema.dataset.field",
            "not valid (",
        ];
        for sql in cases {
            assert_eq!(portable_sql(sql, &GenericDialect {}), None, "{sql}");
        }
    }

    #[test]
    fn keeps_platform_syntax_out() {
        for sql in ["amount::DOUBLE", "IFF(a, b, c)"] {
            assert_eq!(portable_sql(sql, &SnowflakeDialect {}), None, "{sql}");
        }
    }

    #[test]
    fn refuses_every_expression_the_upstream_corpus_rejects() {
        // apache/ossie `compliance/expressions/invalid.txt` at 2f47f85
        let invalid = [
            "1 +",
            "SUM(",
            "(a",
            "a b",
            "CASE WHEN a THEN b",
            "x BETWEEN 1",
            "x IN ()",
            "SELECT a FROM t",
            "a IS",
            "'unterminated",
            "CAST(x AS)",
            "order_date + INTERVAL '7 days'",
            "DATE_ADD(d, INTERVAL 7 DAY)",
            "SUM(DISTINCT)",
            "COUNT(DISTINCT)",
            "x::int",
            "?",
            ":start_date",
            "@start_date",
            "ARRAY[1, 2]",
            "x[1]",
            "{'a': 1}",
            "x LIKE 'a!%' ESCAPE '!'",
            "*",
            "t.*",
        ];
        for sql in invalid {
            assert_eq!(portable_sql(sql, &GenericDialect {}), None, "{sql}");
        }
    }
}
