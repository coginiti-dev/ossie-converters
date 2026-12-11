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

//! Apache Ossie interchange: conversion between Ossie semantic model YAML
//! and Coginiti `.smdl`.
//!
//! The conversion core is stateless and side-effect free — the import
//! direction translates a YAML document into generated `.smdl` file
//! contents (it never writes catalog assets), and the export direction
//! renders one loaded layer as an Ossie document.

#[cfg(test)]
mod examples;
pub mod export;
pub mod extensions;
pub mod import;
#[cfg(test)]
mod interop_tests;
pub mod model;
mod portable;
pub mod schema;
pub mod smdl_write;

/// SQL dialect used to parse expressions during conversion: the
/// platform's own dialect when the platform is registered, the generic
/// dialect otherwise — the same fallback the lineage service uses. Holds
/// the platform object because the dialect borrows from it.
pub(crate) struct ExpressionDialect(Option<std::sync::Arc<dyn crate::sql::SqlPlatform>>);

impl ExpressionDialect {
    pub(crate) fn for_platform(platform: &str) -> Self {
        ExpressionDialect(crate::sql::platform_for(platform).ok())
    }

    pub(crate) fn dialect(&self) -> &dyn crate::sqlparser::dialect::Dialect {
        match self.0.as_deref() {
            Some(platform) => platform.dialect(),
            None => &crate::sqlparser::dialect::GenericDialect {},
        }
    }
}

/// Severity of a conversion finding. Errors accompany a failed
/// conversion; warnings and infos accompany a success and surface in
/// Team's preview UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
    Info,
}

/// One conversion finding, scoped to the object it applies to. Unset
/// scope levels mean the finding is global.
#[derive(Debug, Clone)]
pub struct Diagnostic {
    pub severity: Severity,
    /// Stable machine-readable code; see [`codes`].
    pub code: &'static str,
    pub message: String,
    /// Semantic model name; set only for a 0.1.1 document that holds more
    /// than one model.
    pub model: Option<String>,
    pub dataset: Option<String>,
    /// Field, metric, or relationship name.
    pub item: Option<String>,
}

impl Diagnostic {
    pub fn new(severity: Severity, code: &'static str, message: impl Into<String>) -> Self {
        Diagnostic {
            severity,
            code,
            message: message.into(),
            model: None,
            dataset: None,
            item: None,
        }
    }

    pub fn with_model(mut self, model: Option<&str>) -> Self {
        self.model = model.map(str::to_string);
        self
    }

    pub fn with_dataset(mut self, dataset: &str) -> Self {
        self.dataset = Some(dataset.to_string());
        self
    }

    pub fn with_item(mut self, item: &str) -> Self {
        self.item = Some(item.to_string());
        self
    }
}

/// Stable diagnostic codes shared with the gRPC contract
/// (`proto/semantic_layer_ossie.proto`).
pub mod codes {
    pub const SCHEMA_VIOLATION: &str = "schema_violation";
    pub const UNSUPPORTED_VERSION: &str = "unsupported_version";
    pub const WRAPPED_SEMANTIC_MODEL: &str = "wrapped_semantic_model";
    pub const DATABASE_MISMATCH: &str = "database_mismatch";
    pub const DATABASE_UNVERIFIED: &str = "database_unverified";
    pub const QUERY_SOURCE_UNCHECKED: &str = "query_source_unchecked";
    pub const SOURCE_NOT_IMPORTABLE: &str = "source_not_importable";
    pub const DIALECT_UNAVAILABLE: &str = "dialect_unavailable";
    pub const METRIC_NOT_IMPORTABLE: &str = "metric_not_importable";
    pub const FIELD_NOT_IMPORTABLE: &str = "field_not_importable";
    pub const METRIC_NAME_COLLISION: &str = "metric_name_collision";
    pub const METRIC_DECOMPOSED: &str = "metric_decomposed";
    pub const RELATIONSHIP_EXCLUDED: &str = "relationship_excluded";
    pub const RELATIONSHIP_APPROXIMATED: &str = "relationship_approximated";
    pub const RELATIONSHIP_TARGET_NOT_KEY: &str = "relationship_target_not_key";
    pub const PRIMARY_KEY_COLUMN_DROPPED: &str = "primary_key_column_dropped";
    pub const DROPPED_UNIQUE_KEYS: &str = "dropped_unique_keys";
    pub const DROPPED_IS_TIME: &str = "dropped_is_time";
    pub const DROPPED_AI_CONTEXT: &str = "dropped_ai_context";
    pub const DROPPED_MODEL_METADATA: &str = "dropped_model_metadata";
    pub const INVALID_SYNONYM_DROPPED: &str = "invalid_synonym_dropped";
    pub const FOREIGN_EXTENSION_DROPPED: &str = "foreign_extension_dropped";
    pub const MALFORMED_COGINITI_EXTENSION: &str = "malformed_coginiti_extension";
    pub const INVALID_NAME: &str = "invalid_name";
    pub const DUPLICATE_NAME: &str = "duplicate_name";
    pub const GENERATED_SMDL_INVALID: &str = "generated_smdl_invalid";
    pub const EXISTING_LAYER_INVALID: &str = "existing_layer_invalid";
    pub const LAYER_CONFLICT: &str = "layer_conflict";
    pub const YAML_PARSE_ERROR: &str = "yaml_parse_error";
    pub const ENTITY_EXCLUDED: &str = "entity_excluded";
    pub const CSL_ENTITY_EXCLUDED: &str = "csl_entity_excluded";
    pub const MEASURE_NOT_EXPORTABLE: &str = "measure_not_exportable";
    pub const DIAGNOSTICS_ELIDED: &str = "diagnostics_elided";
    pub const LOSSY_DATATYPE: &str = "lossy_datatype";
    pub const NAME_NOT_IMPORTABLE: &str = "name_not_importable";
    pub const NOTHING_EXPORTABLE: &str = "nothing_exportable";
    pub const MEASURE_APPROXIMATED: &str = "measure_approximated";
    pub const RENAMED_ON_COLLISION: &str = "renamed_on_collision";
    pub const DATASET_NAME_SHARED: &str = "dataset_name_shared";
    pub const LAYER_NOT_LOADED: &str = "layer_not_loaded";
    pub const HIDDEN_FIELD_ADDED: &str = "hidden_field_added";
    pub const FIELD_APPROXIMATED: &str = "field_approximated";
    pub const ACCESS_POLICY_NOT_PORTABLE: &str = "access_policy_not_portable";
    pub const ACCESS_POLICY_RESTORED: &str = "access_policy_restored";
    pub const ACCESS_POLICY_NOT_RESTORED: &str = "access_policy_not_restored";
}

/// Findings carried back before the tail is elided. The response travels over
/// the same message limit the request arrived on, and a large document can
/// produce a warning per field.
pub(crate) const MAX_REPORTED_DIAGNOSTICS: usize = 200;

/// Trim a finding list to [`MAX_REPORTED_DIAGNOSTICS`], replacing the tail
/// with one note counting what was left out.
pub(crate) fn elide_extra_diagnostics(diagnostics: &mut Vec<Diagnostic>) {
    if diagnostics.len() <= MAX_REPORTED_DIAGNOSTICS {
        return;
    }
    let elided = diagnostics.len() - (MAX_REPORTED_DIAGNOSTICS - 1);
    diagnostics.truncate(MAX_REPORTED_DIAGNOSTICS - 1);
    diagnostics.push(Diagnostic::new(
        Severity::Warning,
        codes::DIAGNOSTICS_ELIDED,
        format!("{elided} further findings were left out of this response"),
    ));
}

#[cfg(test)]
mod tests {
    use super::ExpressionDialect;
    use crate::parsing_common::sql_expression::parse_expression;

    #[test]
    fn unregistered_platform_falls_back_to_the_generic_dialect() {
        let dialect = ExpressionDialect::for_platform("nonexistent");
        let parsed = parse_expression("a + b * 2", dialect.dialect());
        assert!(parsed.is_ok());
    }

    #[test]
    fn registered_platform_resolves_its_own_dialect() {
        let dialect = ExpressionDialect::for_platform("snowflake");
        let parsed = parse_expression("amount::DOUBLE", dialect.dialect());
        assert!(parsed.is_ok());
    }
}
