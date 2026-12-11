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

//! Parser side of the `db2` platform: the dialect its model expressions
//! parse with, and how it writes a string literal.

use crate::sqlparser::{
    ast::{self},
    dialect::{Dialect as ParserDialect, GenericDialect},
    parser::{Parser, ParserError},
    tokenizer::Token,
};

use super::PlatformDialect;

pub struct Db2PlatformDialect {
    parser: GenericDialect,
}

impl Db2PlatformDialect {
    pub fn new() -> Self {
        Self {
            parser: GenericDialect {},
        }
    }
}

impl std::fmt::Debug for Db2PlatformDialect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Db2PlatformDialect").finish()
    }
}

impl ParserDialect for Db2PlatformDialect {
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

    fn parse_prefix(&self, parser: &mut Parser) -> Option<Result<ast::Expr, ParserError>> {
        if unquoted_word(&parser.peek_token().token, "CURRENT")
            && unquoted_word(&parser.peek_nth_token(1).token, "TIMESTAMP")
        {
            parser.next_token();
            parser.next_token();
            return Some(
                parser.parse_time_functions(ast::ObjectName::from(vec![ast::Ident::new("CURRENT_TIMESTAMP")])),
            );
        }
        None
    }

    fn parse_infix(&self, parser: &mut Parser, expr: &ast::Expr, _: u8) -> Option<Result<ast::Expr, ParserError>> {
        let subtract = match parser.peek_token().token {
            Token::Plus => false,
            Token::Minus => true,
            _ => return None,
        };
        let mut index = 1;
        let negative = match parser.peek_nth_token(index).token {
            Token::Plus => {
                index += 1;
                false
            }
            Token::Minus => {
                index += 1;
                true
            }
            _ => false,
        };
        let Token::Number(number, _) = parser.peek_nth_token(index).token else {
            return None;
        };
        if number.is_empty() || !number.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        index += 1;
        let unit = parser.peek_nth_token(index).token;
        if !unquoted_word(&unit, "DAY") && !unquoted_word(&unit, "DAYS") {
            return None;
        }
        for _ in 0..=index {
            parser.next_token();
        }
        let mut days = value(ast::Value::Number(number, false));
        if subtract ^ negative {
            days = ast::Expr::UnaryOp {
                op: ast::UnaryOperator::Minus,
                expr: Box::new(days),
            };
        }
        Some(Ok(function("ADD_DAYS", vec![expr.clone(), days])))
    }
}

impl PlatformDialect for Db2PlatformDialect {}

pub(super) fn unquoted_word(token: &Token, expected: &str) -> bool {
    matches!(token, Token::Word(word) if word.quote_style.is_none() && word.value.eq_ignore_ascii_case(expected))
}

pub(super) fn value(value: ast::Value) -> ast::Expr {
    ast::Expr::Value(value.with_empty_span())
}

pub(super) fn function(name: &str, args: Vec<ast::Expr>) -> ast::Expr {
    ast::Expr::Function(ast::Function {
        name: ast::ObjectName::from(vec![ast::Ident::new(name)]),
        uses_odbc_syntax: false,
        parameters: ast::FunctionArguments::None,
        args: ast::FunctionArguments::List(ast::FunctionArgumentList {
            duplicate_treatment: None,
            args: args
                .into_iter()
                .map(|arg| ast::FunctionArg::Unnamed(ast::FunctionArgExpr::Expr(arg)))
                .collect(),
            clauses: vec![],
        }),
        filter: None,
        null_treatment: None,
        over: None,
        within_group: vec![],
    })
}
