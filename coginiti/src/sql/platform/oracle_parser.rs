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

//! Parser side of the `oracle` platform: the dialect its model expressions
//! parse with, and how it writes a string literal.

use crate::sqlparser::{
    ast::{self},
    dialect::{Dialect as ParserDialect, GenericDialect},
    parser::{Parser, ParserError},
    tokenizer::Token,
};

use super::PlatformDialect;

pub struct OraclePlatformDialect {
    parser: GenericDialect,
}

impl OraclePlatformDialect {
    pub fn new() -> Self {
        Self {
            parser: GenericDialect {},
        }
    }
}

impl std::fmt::Debug for OraclePlatformDialect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OraclePlatformDialect").finish()
    }
}

impl ParserDialect for OraclePlatformDialect {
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
        let number_token = parser.peek_token();
        let suffix_token = parser.peek_nth_token(1);
        let (Token::Number(text, _), Token::Word(suffix)) = (&number_token.token, &suffix_token.token) else {
            return None;
        };
        if suffix.quote_style.is_some() || number_token.span.end != suffix_token.span.start {
            return None;
        }
        let dtype = match suffix.value.to_ascii_uppercase().as_str() {
            "F" => "BINARY_FLOAT",
            "D" => "BINARY_DOUBLE",
            _ => return None,
        };
        parser.next_token();
        parser.next_token();
        Some(Ok(sql_cast(string(text), custom_type(dtype))))
    }
}

impl PlatformDialect for OraclePlatformDialect {}

pub(super) fn custom_type(name: &str) -> ast::DataType {
    ast::DataType::Custom(ast::ObjectName::from(vec![ast::Ident::new(name)]), vec![])
}

pub(super) fn string(value: &str) -> ast::Expr {
    ast::Expr::Value(ast::Value::SingleQuotedString(value.into()).with_empty_span())
}

pub(super) fn sql_cast(expr: ast::Expr, data_type: ast::DataType) -> ast::Expr {
    ast::Expr::Cast {
        kind: ast::CastKind::Cast,
        expr: Box::new(expr),
        data_type,
        format: None,
    }
}
