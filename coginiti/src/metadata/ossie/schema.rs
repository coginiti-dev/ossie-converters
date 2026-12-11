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

//! Validation of Ossie documents against the core schema of the `ossie`
//! submodule this repository pins (JSON Schema draft 2020-12).
//!
//! Validation runs before any translation so malformed input fails fast
//! with schema-level errors. The schema `const`-pins the version it
//! describes; [`SpecVersion`] names it, and a test fails when the pin moves
//! to another version. Ossie 0.1.1 documents are not supported.

use serde_json::Value;
use std::sync::OnceLock;

/// Supported Ossie specification versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecVersion {
    /// Draft 0.3.0.dev0: one semantic model per document, its properties at
    /// the root, `nonportable_extensions` and `nonportable_dialects`.
    V0_3_0Dev0,
}

impl SpecVersion {
    pub const SUPPORTED: [&'static str; 1] = ["0.3.0.dev0"];
    /// The version export writes.
    pub const EXPORTED: SpecVersion = SpecVersion::V0_3_0Dev0;

    pub fn from_str(version: &str) -> Option<Self> {
        match version {
            "0.3.0.dev0" => Some(SpecVersion::V0_3_0Dev0),
            _ => None,
        }
    }

    /// The version string as it appears in a document's `version` field.
    pub const fn as_str(self) -> &'static str {
        match self {
            SpecVersion::V0_3_0Dev0 => "0.3.0.dev0",
        }
    }

    fn validator(self) -> &'static jsonschema::Validator {
        static VALIDATOR: OnceLock<jsonschema::Validator> = OnceLock::new();
        VALIDATOR.get_or_init(|| {
            jsonschema::validator_for(pinned_schema()).expect("the Ossie core schema is a valid JSON Schema")
        })
    }
}

/// `core-spec/ossie-schema.json` of the pinned `ossie` submodule.
fn pinned_schema() -> &'static Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        serde_json::from_str(include_str!("../../../../ossie/core-spec/ossie-schema.json"))
            .expect("the Ossie core schema is valid JSON")
    })
}

/// One schema-validation finding: the failing document location and the
/// validator's message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaViolation {
    /// JSON-pointer-style path into the document (`/datasets/0/...`).
    pub instance_path: String,
    pub message: String,
}

/// Violations gathered before the walk stops. A structurally wrong document
/// yields one per failing node.
pub const MAX_VIOLATIONS: usize = 200;

/// Longest violation message kept: a type failure embeds the offending
/// instance, so a count cap alone would not bound the response.
pub const MAX_VIOLATION_MESSAGE: usize = 500;

/// Why a document failed schema validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaError {
    /// `version` is missing or not a string.
    MissingVersion,
    /// `version` names a spec version this converter does not support.
    UnsupportedVersion { version: String },
    /// A 0.3.0.dev0 document still wraps its model in `semantic_model`, the
    /// 0.1.1 shape. The schema alone would report it as a missing `name` and
    /// `datasets` plus an unknown key.
    WrappedModel,
    /// The document does not conform to the schema for its version.
    Violations {
        /// More violations existed than were kept.
        more: bool,
        version: SpecVersion,
        violations: Vec<SchemaViolation>,
    },
}

/// Validate a parsed document against the vendored schema matching its
/// `version`. Returns the detected version on success.
pub fn validate(document: &Value) -> Result<SpecVersion, SchemaError> {
    let version_str = document
        .get("version")
        .and_then(Value::as_str)
        .ok_or(SchemaError::MissingVersion)?;
    let version = SpecVersion::from_str(version_str).ok_or_else(|| SchemaError::UnsupportedVersion {
        version: version_str.to_string(),
    })?;
    if version == SpecVersion::V0_3_0Dev0 && document.get("semantic_model").is_some() {
        return Err(SchemaError::WrappedModel);
    }

    // One past the cap is enough to know more exist.
    let mut violations: Vec<SchemaViolation> = version
        .validator()
        .iter_errors(document)
        .take(MAX_VIOLATIONS + 1)
        .map(|error| SchemaViolation {
            instance_path: truncated(error.instance_path().to_string(), MAX_VIOLATION_MESSAGE),
            message: truncated(error.to_string(), MAX_VIOLATION_MESSAGE),
        })
        .collect();

    if violations.is_empty() {
        return Ok(version);
    }
    let more = violations.len() > MAX_VIOLATIONS;
    violations.truncate(MAX_VIOLATIONS);
    Err(SchemaError::Violations {
        version,
        violations,
        more,
    })
}

/// Shorten to `limit` characters, marking that it was cut. Characters, not
/// bytes, so the result is never split mid-codepoint.
fn truncated(text: String, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text;
    }
    let kept: String = text.chars().take(limit).collect();
    format!("{kept}… (truncated)")
}

/// Deserializes the models of a document of `version`.
pub(crate) fn models(
    version: SpecVersion,
    document: serde_json::Value,
) -> Result<Vec<crate::metadata::ossie::model::SemanticModel>, serde_json::Error> {
    match version {
        SpecVersion::V0_3_0Dev0 => {
            serde_json::from_value::<crate::metadata::ossie::model::OssieDocument>(document).map(|doc| vec![doc.model])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn minimal_doc(version: &str) -> Value {
        let model = json!({
            "name": "m",
            "datasets": [{"name": "orders", "source": "db.public.orders"}]
        });
        let mut doc = model;
        doc["version"] = json!(version);
        doc
    }

    /// The dataset list of `minimal_doc`, whichever shape it has.
    fn datasets(doc: &mut Value) -> &mut Value {
        match doc.get("semantic_model") {
            Some(_) => &mut doc["semantic_model"][0]["datasets"],
            None => &mut doc["datasets"],
        }
    }

    #[test]
    fn accepts_every_supported_version() {
        assert_eq!(validate(&minimal_doc("0.3.0.dev0")).unwrap(), SpecVersion::V0_3_0Dev0);
    }

    /// The submodule pin decides the schema; this converter names its
    /// version. A pin that moves to another version fails here until
    /// [`SpecVersion`] follows it.
    #[test]
    fn the_pinned_schema_describes_the_supported_version() {
        assert_eq!(
            pinned_schema()["properties"]["version"]["const"].as_str(),
            Some(SpecVersion::EXPORTED.as_str())
        );
    }

    #[test]
    fn export_writes_a_supported_version() {
        assert_eq!(
            SpecVersion::from_str(SpecVersion::EXPORTED.as_str()),
            Some(SpecVersion::EXPORTED)
        );
    }

    #[test]
    fn rejects_unsupported_version() {
        // 0.2.0.dev0 was never released and upstream refuses it too.
        for version in ["0.3.0", "0.2.0.dev0", "0.1.1"] {
            match validate(&minimal_doc(version)) {
                Err(SchemaError::UnsupportedVersion { version: found }) => assert_eq!(found, version),
                other => panic!("expected UnsupportedVersion for {version}, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_flood_of_violations_is_bounded_in_count_and_in_size() {
        let big = "x".repeat(50_000);
        let datasets: Vec<Value> = (0..MAX_VIOLATIONS + 50)
            .map(|index| json!({"name": format!("d{index}"), "source": [big.clone()]}))
            .collect();
        let doc = json!({
            "version": "0.3.0.dev0",
            "name": "m",
            "datasets": datasets,
        });

        let Err(SchemaError::Violations { violations, more, .. }) = validate(&doc) else {
            panic!("expected violations");
        };

        assert!(more, "the tail should be reported as elided");
        assert_eq!(violations.len(), MAX_VIOLATIONS);
        for violation in &violations {
            assert!(
                violation.message.chars().count() <= MAX_VIOLATION_MESSAGE + 16,
                "message not truncated: {} chars",
                violation.message.chars().count()
            );
        }
    }

    #[test]
    fn rejects_missing_version() {
        let doc = json!({"name": "m", "datasets": []});
        assert!(matches!(validate(&doc), Err(SchemaError::MissingVersion)));
    }

    #[test]
    fn reports_schema_violations_with_paths() {
        // `source` is required on datasets.
        let doc = json!({
            "version": "0.3.0.dev0",
            "name": "m",
            "datasets": [{"name": "orders"}]
        });
        match validate(&doc) {
            Err(SchemaError::Violations {
                version, violations, ..
            }) => {
                assert_eq!(version, SpecVersion::V0_3_0Dev0);
                assert!(!violations.is_empty());
                assert!(violations[0].instance_path.contains("/datasets/0"));
            }
            other => panic!("expected Violations, got {other:?}"),
        }
    }

    #[test]
    fn datatype_is_valid() {
        let mut doc = minimal_doc("0.3.0.dev0");
        datasets(&mut doc)[0]["fields"] = json!([{
            "name": "amount",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": "amount"}]},
            "datatype": "Decimal"
        }]);
        assert!(validate(&doc).is_ok());
    }

    #[test]
    fn a_0_3_0_document_holds_its_model_at_the_root() {
        let model = minimal_doc("0.3.0.dev0");
        let wrapped = json!({"version": "0.3.0.dev0", "semantic_model": [model]});
        assert_eq!(validate(&wrapped).unwrap_err(), SchemaError::WrappedModel);
    }

    #[test]
    fn names_must_not_be_empty() {
        let mut doc = minimal_doc("0.3.0.dev0");
        datasets(&mut doc)[0]["name"] = json!("");
        assert!(matches!(validate(&doc), Err(SchemaError::Violations { .. })));
    }

    #[test]
    fn a_0_3_0_key_must_name_at_least_one_column() {
        // apache/ossie#574: `minItems: 1` on primary_key, unique_keys and each
        // unique key.
        for (version, key, ok) in [
            ("0.3.0.dev0", json!({"primary_key": []}), false),
            ("0.3.0.dev0", json!({"unique_keys": []}), false),
            ("0.3.0.dev0", json!({"unique_keys": [[]]}), false),
            (
                "0.3.0.dev0",
                json!({"primary_key": ["id"], "unique_keys": [["id"]]}),
                true,
            ),
        ] {
            let mut doc = minimal_doc(version);
            for (name, value) in key.as_object().unwrap() {
                datasets(&mut doc)[0][name] = value.clone();
            }
            assert_eq!(validate(&doc).is_ok(), ok, "{version} with {key}");
        }
    }

    fn field(expression: Value) -> Value {
        json!({"name": "amount", "expression": expression})
    }

    #[test]
    fn a_0_3_0_document_uses_the_renamed_keys() {
        // apache/ossie#522 and #817: the old spellings are not accepted.
        for (dataset_extra, ok) in [
            (
                json!({"nonportable_extensions": [{"vendor_name": "COGINITI", "data": {"v": 1}}]}),
                true,
            ),
            (
                json!({"custom_extensions": [{"vendor_name": "COGINITI", "data": {"v": 1}}]}),
                false,
            ),
            (
                json!({"nonportable_extensions": [{"vendor_name": "COGINITI", "data": "{\"v\": 1}"}]}),
                false,
            ),
            (
                json!({"fields": [field(json!({"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": "amount"}]}))]}),
                true,
            ),
            (
                json!({"fields": [field(json!({"dialects": [{"dialect": "ANSI_SQL", "expression": "amount"}]}))]}),
                false,
            ),
            (json!({"fields": [field(json!({"sql": "amount"}))]}), true),
            (json!({"fields": [field(json!({}))]}), false),
        ] {
            let mut doc = minimal_doc("0.3.0.dev0");
            for (name, value) in dataset_extra.as_object().unwrap() {
                datasets(&mut doc)[0][name] = value.clone();
            }
            assert_eq!(validate(&doc).is_ok(), ok, "{dataset_extra}");
        }
    }

    #[test]
    fn a_0_3_0_dialect_or_vendor_is_any_non_empty_string() {
        for (dialect, vendor, ok) in [
            ("GOODDATA_MAQL_2", "ACME", true),
            ("", "ACME", false),
            ("ANSI_SQL", "", false),
        ] {
            let mut doc = minimal_doc("0.3.0.dev0");
            datasets(&mut doc)[0]["fields"] = json!([{
                "name": "amount",
                "expression": {"nonportable_dialects": [{"dialect": dialect, "expression": "amount"}]},
                "nonportable_extensions": [{"vendor_name": vendor, "data": {}}]
            }]);
            assert_eq!(validate(&doc).is_ok(), ok, "dialect {dialect:?}, vendor {vendor:?}");
        }
    }

    #[test]
    fn a_0_3_0_key_names_each_field_once() {
        // apache/ossie#705. The schema compares exactly; the case-insensitive
        // rule of the spec text is the converter's to enforce.
        for (key, ok) in [
            (json!({"primary_key": ["id", "id"]}), false),
            (json!({"unique_keys": [["a", "a"]]}), false),
            (json!({"primary_key": ["id"], "unique_keys": [["a", "b"]]}), true),
        ] {
            let mut doc = minimal_doc("0.3.0.dev0");
            for (name, value) in key.as_object().unwrap() {
                datasets(&mut doc)[0][name] = value.clone();
            }
            assert_eq!(validate(&doc).is_ok(), ok, "{key}");
        }
    }
}
