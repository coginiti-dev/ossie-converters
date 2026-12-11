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

//! Parser side of the `yellowbrick` platform: the dialect its model expressions
//! parse with, and how it writes a string literal.

use crate::sqlparser::dialect::{Dialect as ParserDialect, PostgreSqlDialect};

use super::PlatformDialect;

pub struct YellowbrickPlatformDialect {
    parser: PostgreSqlDialect,
}

impl YellowbrickPlatformDialect {
    pub fn new() -> Self {
        Self {
            parser: PostgreSqlDialect {},
        }
    }
}

impl std::fmt::Debug for YellowbrickPlatformDialect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YellowbrickPlatformDialect").finish()
    }
}

impl ParserDialect for YellowbrickPlatformDialect {
    fn is_identifier_start(&self, ch: char) -> bool {
        self.parser.is_identifier_start(ch)
    }

    fn is_identifier_part(&self, ch: char) -> bool {
        self.parser.is_identifier_part(ch)
    }

    fn is_delimited_identifier_start(&self, ch: char) -> bool {
        self.parser.is_delimited_identifier_start(ch)
    }

    fn supports_string_literal_backslash_escape(&self) -> bool {
        self.parser.supports_string_literal_backslash_escape()
    }

    fn supports_unicode_string_literal(&self) -> bool {
        self.parser.supports_unicode_string_literal()
    }

    /// Yellowbrick parses as Postgres, which accepts `AGG(x) FILTER (WHERE p)`;
    /// without this the wrapper suppresses a capability of the dialect it
    /// wraps. The other engines keep the default, having no FILTER clause.
    fn supports_filter_during_aggregation(&self) -> bool {
        self.parser.supports_filter_during_aggregation()
    }
}

impl PlatformDialect for YellowbrickPlatformDialect {}
