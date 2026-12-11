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

//! The platforms of the Coginiti semantic layer, parser side only: the name
//! a platform is registered under, the dialect its model expressions parse
//! with, and how it writes a string literal. The converter never renders a
//! query, so the unparser half of each platform is not here.

mod bigquery_parser;
mod databricks_parser;
mod db2_parser;
mod mssql_parser;
mod netezza_parser;
mod oracle_parser;
mod postgres_parser;
mod redshift_parser;
mod snowflake_parser;
mod teradata_parser;
mod yellowbrick_parser;

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

/// The parser dialect of a platform, and its string literal syntax.
pub trait PlatformDialect: sqlparser::dialect::Dialect + Send + Sync {
    /// Returns a complete single string literal for this SQL dialect, including delimiters.
    fn quote_string_literal(&self, value: &str) -> String {
        quote_standard_single_quoted_string(value)
    }
}

pub(crate) fn quote_standard_single_quoted_string(value: &str) -> String {
    let mut literal = String::with_capacity(value.len() + 2);
    literal.push('\'');

    for ch in value.chars() {
        match ch {
            '\'' => literal.push_str("''"),
            _ => literal.push(ch),
        }
    }

    literal.push('\'');
    literal
}

pub trait SqlPlatform: Send + Sync {
    fn name(&self) -> &'static str;
    fn dialect(&self) -> &dyn PlatformDialect;
}

struct Platform {
    name: &'static str,
    dialect: Box<dyn PlatformDialect>,
}

impl SqlPlatform for Platform {
    fn name(&self) -> &'static str {
        self.name
    }

    fn dialect(&self) -> &dyn PlatformDialect {
        self.dialect.as_ref()
    }
}

/// A platform name no platform is registered under.
#[derive(Debug, thiserror::Error)]
#[error("Unsupported platform '{platform}'. Supported platforms: {}", supported.join(", "))]
pub struct UnsupportedPlatform {
    pub platform: String,
    pub supported: Vec<String>,
}

fn registry() -> &'static HashMap<&'static str, Arc<dyn SqlPlatform>> {
    static REGISTRY: OnceLock<HashMap<&'static str, Arc<dyn SqlPlatform>>> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let platform = |name: &'static str, dialect: Box<dyn PlatformDialect>| -> Arc<dyn SqlPlatform> {
            Arc::new(Platform { name, dialect })
        };
        let mut map: HashMap<&'static str, Arc<dyn SqlPlatform>> = HashMap::new();
        // DataFusion parses with the Postgres dialect.
        map.insert(
            "datafusion",
            platform("datafusion", Box::new(postgres_parser::PostgresPlatformDialect::new())),
        );
        map.insert(
            "postgres",
            platform("postgres", Box::new(postgres_parser::PostgresPlatformDialect::new())),
        );
        map.insert(
            "bigquery",
            platform("bigquery", Box::new(bigquery_parser::BigQueryPlatformDialect::new())),
        );
        map.insert(
            "redshift",
            platform("redshift", Box::new(redshift_parser::RedshiftPlatformDialect::new())),
        );
        map.insert(
            "snowflake",
            platform("snowflake", Box::new(snowflake_parser::SnowflakePlatformDialect::new())),
        );
        map.insert(
            "yellowbrick",
            platform(
                "yellowbrick",
                Box::new(yellowbrick_parser::YellowbrickPlatformDialect::new()),
            ),
        );
        map.insert(
            "databricks",
            platform(
                "databricks",
                Box::new(databricks_parser::DatabricksPlatformDialect::new()),
            ),
        );
        map.insert(
            "db2 warehouse",
            platform("db2 warehouse", Box::new(db2_parser::Db2PlatformDialect::new())),
        );
        map.insert(
            "oracle",
            platform("oracle", Box::new(oracle_parser::OraclePlatformDialect::new())),
        );
        map.insert(
            "netezza",
            platform("netezza", Box::new(netezza_parser::NetezzaPlatformDialect::new())),
        );
        map.insert(
            "teradata",
            platform("teradata", Box::new(teradata_parser::TeradataPlatformDialect::new())),
        );
        let ms = platform("ms sql", Box::new(mssql_parser::MsSqlPlatformDialect::new()));
        map.insert("ms sql", ms.clone());
        for team_id in [
            "ms azure sql database",
            "ms azure sql data warehouse",
            "ms fabric sql database",
            "ms fabric warehouse",
            "cloudsql sql server",
        ] {
            map.insert(team_id, ms.clone());
        }
        map
    })
}

/// The platform registered under `name` (case-insensitive).
pub fn platform_for(name: &str) -> Result<Arc<dyn SqlPlatform>, UnsupportedPlatform> {
    let key = name.to_lowercase();
    registry()
        .get(key.as_str())
        .cloned()
        .ok_or_else(|| UnsupportedPlatform {
            platform: name.to_string(),
            supported: registry().keys().map(|s| s.to_string()).collect(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each platform resolves under its own name and writes a string literal
    /// the way the Coginiti semantic layer does (the expectations are the
    /// product's own platform tests). A domain template's text value is
    /// written with it.
    #[test]
    fn every_platform_resolves_and_quotes_as_the_semantic_layer() {
        let backslash_escaped = [r"'O\'Reilly'", r"'a\\b'"];
        let doubled_quote = ["'O''Reilly'", r"'a\b'"];
        for (name, expected) in [
            ("datafusion", doubled_quote),
            ("postgres", doubled_quote),
            ("yellowbrick", doubled_quote),
            ("ms sql", doubled_quote),
            ("db2 warehouse", doubled_quote),
            ("oracle", doubled_quote),
            ("netezza", doubled_quote),
            ("teradata", doubled_quote),
            ("snowflake", backslash_escaped),
            ("redshift", backslash_escaped),
            ("bigquery", backslash_escaped),
            ("databricks", backslash_escaped),
        ] {
            let platform = platform_for(name).unwrap_or_else(|error| panic!("{error}"));
            assert_eq!(platform.name(), name);
            let quoted = [
                platform.dialect().quote_string_literal("O'Reilly"),
                platform.dialect().quote_string_literal(r"a\b"),
            ];
            assert_eq!(quoted, expected, "{name}");
        }
    }

    #[test]
    fn microsoft_aliases_resolve_to_ms_sql_and_names_ignore_case() {
        for alias in [
            "ms azure sql database",
            "ms azure sql data warehouse",
            "ms fabric sql database",
            "ms fabric warehouse",
            "cloudsql sql server",
            "MS SQL",
        ] {
            assert_eq!(platform_for(alias).unwrap().name(), "ms sql", "{alias}");
        }
    }

    #[test]
    fn an_unknown_platform_names_the_supported_ones() {
        let Err(error) = platform_for("sybase") else {
            panic!("sybase is not a platform");
        };
        assert!(
            error.to_string().starts_with("Unsupported platform 'sybase'"),
            "{error}"
        );
        assert!(error.supported.iter().any(|name| name == "postgres"));
    }
}
