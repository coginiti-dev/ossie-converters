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

//! The `COGINITI` custom extension: the round-trip escape hatch for smdl
//! constructs Ossie cannot represent.
//!
//! Version 1 carries exactly the keys agreed in the design doc — every
//! key is a compatibility promise. The payload is the `data` object of a
//! `nonportable_extensions` entry with `vendor_name: "COGINITI"`; documents
//! older than 0.3.0 carry it as a JSON string under `custom_extensions`.

use crate::metadata::ossie::model::NonportableExtension;
use serde::{Deserialize, Serialize};

pub const COGINITI_VENDOR: &str = "COGINITI";

/// Payload shape this build writes and reads. Any other version is ignored
/// rather than read with these semantics; see [`scan`].
pub const COGINITI_EXTENSION_VERSION: u32 = 1;

/// Payload of a `COGINITI` custom extension.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoginitiExtension {
    /// Payload schema version; always 1 for this shape.
    pub v: u32,
    /// Fields/measures: smdl `hidden` flag.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    /// Measures: smdl measure `filter`. A filtered measure exports its
    /// metric as the CASE-folded aggregate (correct numbers for every
    /// consumer) and stashes the original `filter` here, together with
    /// `measure_expr`, so re-import restores the clean shape. A `filter`
    /// without `measure_expr` (hand-authored) applies to the metric's own
    /// expression, the original v1 meaning.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    /// Measures: the original smdl measure expression, stashed alongside
    /// `filter` when the exported metric folded the filter into a CASE.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measure_expr: Option<String>,
    /// Relationships: the original smdl join type (records an inversion
    /// performed on export, e.g. `one_to_many`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub join_type: Option<String>,
    /// Relationships: the full original smdl join expression, recorded
    /// when the column arrays carry only its equality core (the expr also
    /// contains non-equality conjuncts Ossie cannot represent).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub join_expr: Option<String>,
    /// Metrics: the original smdl derived-measure formula (post-aggregate
    /// arithmetic over other measures), stashed when the exported metric is
    /// that formula expanded into standalone aggregate SQL — correct numbers
    /// for a consumer that evaluates it at one grain, and the clean derived
    /// shape again on re-import. Requires `entity`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derived_expr: Option<String>,
    /// Metrics: the smdl fields of a cumulative measure, stashed when the
    /// exported metric is its window over the base measure's aggregate.
    /// Re-import restores the measure from them. Requires `entity`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cumulative: Option<CumulativeRef>,
    /// Metrics: the smdl `non_additive` block of a measure, stashed when the
    /// exported metric is its plain aggregate. Re-import adds the block to the
    /// measure the metric SQL gives.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub non_additive: Option<NonAdditiveRef>,
    /// Fields: the authored smdl dimension expression, stashed when it names
    /// other dimensions. An Ossie field reads source columns only, so the
    /// exported expression has theirs spliced in; re-import restores the
    /// authored one, and with it the dependency on those dimensions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_expr: Option<String>,
    /// Metrics: the entity that owns the measure. Metric SQL is
    /// model-global, so the anchor cannot always be recovered from it: a
    /// `derived_expr` expansion, a filter over a related entity folded into
    /// the aggregate, or `COUNT(1)` in a model with several datasets.
    /// Required by `derived_expr`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity: Option<String>,
    /// Datasets: the authored CSL block source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csl: Option<CslRef>,
    /// Datasets and metrics: smdl label (Ossie has no `label` there).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Objects renamed by collision qualification on export.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_name: Option<String>,
    /// Semantic model: the layer's access policy as authored smdl blocks —
    /// connection parameters, domain templates, tenancy and domains, in that
    /// order. Ossie has no governed view and no row isolation, so a consumer
    /// reads the ungoverned model; re-import writes the blocks back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_policy: Option<Vec<PolicyBlock>>,
}

/// One top-level smdl block of a layer's access policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBlock {
    /// `connection_parameter`, `domain_template`, `tenancy` or `domain`.
    pub kind: String,
    /// The block's label; a tenancy block has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The block as authored, from its keyword to its closing brace.
    pub smdl: String,
    /// Name of the layer file the block was authored in, without its folder:
    /// re-import writes it back there, beside the entity files.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

impl PolicyBlock {
    pub const CONNECTION_PARAMETER: &'static str = "connection_parameter";
    pub const DOMAIN_TEMPLATE: &'static str = "domain_template";
    pub const TENANCY: &'static str = "tenancy";
    pub const DOMAIN: &'static str = "domain";

    /// How a diagnostic names the block: `domain 'emea'`, `the tenancy`.
    pub fn subject(&self) -> String {
        match &self.name {
            Some(name) => format!("{} '{name}'", self.kind),
            None => format!("the {}", self.kind),
        }
    }
}

impl CoginitiExtension {
    /// True when the payload carries nothing beyond its version. The
    /// exhaustive destructuring makes the compiler flag this method when
    /// a field is added — an enumerated check silently dropped
    /// `join_expr`-only payloads once.
    pub fn is_empty(&self) -> bool {
        let CoginitiExtension {
            v: _,
            hidden,
            filter,
            measure_expr,
            join_type,
            join_expr,
            derived_expr,
            cumulative,
            non_additive,
            field_expr,
            entity,
            csl,
            label,
            original_name,
            access_policy,
        } = self;
        hidden.is_none()
            && filter.is_none()
            && measure_expr.is_none()
            && join_type.is_none()
            && join_expr.is_none()
            && derived_expr.is_none()
            && cumulative.is_none()
            && non_additive.is_none()
            && field_expr.is_none()
            && entity.is_none()
            && csl.is_none()
            && label.is_none()
            && original_name.is_none()
            && access_policy.is_none()
    }
}

/// A cumulative measure as smdl writes it. `window` and `grain_to_date` are
/// exclusive, as in smdl.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CumulativeRef {
    pub base: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grain_to_date: Option<String>,
    pub time_dimension: String,
}

/// A measure's `non_additive` block, with the dimension always named, even
/// when smdl took it from the entity's `time_dimension`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NonAdditiveRef {
    pub dimension: String,
    /// `"first"` or `"last"`.
    pub window_choice: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub window_groupings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CslRef {
    pub package: String,
    pub block: String,
}

/// Outcome of scanning one `nonportable_extensions` list.
#[derive(Debug, Clone, Default)]
pub struct ExtensionScan {
    /// The parsed `COGINITI` payload, when present and well-formed.
    pub coginiti: Option<CoginitiExtension>,
    /// `COGINITI` entries whose `data` was not valid payload JSON.
    pub malformed_coginiti: Vec<String>,
    /// Vendors other than `COGINITI` whose extensions cannot be preserved
    /// (smdl has no extension storage), with their entry counts.
    pub foreign_vendors: Vec<(String, usize)>,
}

/// Scan a `nonportable_extensions` list, separating our payload from
/// foreign vendors' entries.
pub fn scan(extensions: &[NonportableExtension]) -> ExtensionScan {
    let mut result = ExtensionScan::default();
    for extension in extensions {
        if extension.vendor_name.eq_ignore_ascii_case(COGINITI_VENDOR) {
            let parsed = match &extension.data {
                serde_json::Value::String(legacy) => serde_json::from_str::<CoginitiExtension>(legacy),
                data => serde_json::from_value::<CoginitiExtension>(data.clone()),
            };
            match parsed {
                // A later shape may reuse a key differently, so the document
                // degrades to its plain Ossie reading rather than misread it.
                Ok(payload) if payload.v != COGINITI_EXTENSION_VERSION => result.malformed_coginiti.push(format!(
                    "payload version {} is not supported (this build reads version {})",
                    payload.v, COGINITI_EXTENSION_VERSION
                )),
                Ok(payload) => {
                    // Last well-formed entry wins; more than one is not
                    // expected from our own exporter.
                    result.coginiti = Some(payload);
                }
                Err(error) => result.malformed_coginiti.push(error.to_string()),
            }
        } else {
            match result
                .foreign_vendors
                .iter_mut()
                .find(|(vendor, _)| vendor == &extension.vendor_name)
            {
                Some((_, count)) => *count += 1,
                None => result.foreign_vendors.push((extension.vendor_name.clone(), 1)),
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A legacy entry: `data` is a JSON-encoded string.
    fn ext(vendor: &str, data: &str) -> NonportableExtension {
        NonportableExtension {
            vendor_name: vendor.into(),
            data: data.into(),
        }
    }

    #[test]
    fn reads_the_payload_as_an_object_and_as_a_legacy_string() {
        let object = NonportableExtension {
            vendor_name: "COGINITI".into(),
            data: serde_json::json!({"v": 1, "hidden": true}),
        };
        for extension in [object, ext("COGINITI", "{\"v\": 1, \"hidden\": true}")] {
            let scan = scan(&[extension]);
            assert_eq!(scan.coginiti.expect("payload parsed").hidden, Some(true));
            assert!(scan.malformed_coginiti.is_empty());
        }
    }

    #[test]
    fn a_payload_that_is_neither_object_nor_string_is_malformed() {
        let scan = scan(&[NonportableExtension {
            vendor_name: "COGINITI".into(),
            data: serde_json::json!([1, 2]),
        }]);
        assert!(scan.coginiti.is_none());
        assert_eq!(scan.malformed_coginiti.len(), 1);
    }

    #[test]
    fn a_payload_from_a_later_version_is_ignored_not_reinterpreted() {
        let scan = scan(&[ext("COGINITI", "{\"v\": 2, \"filter\": \"status = 'x'\"}")]);

        assert!(scan.coginiti.is_none());
        assert_eq!(scan.malformed_coginiti.len(), 1);
        assert!(
            scan.malformed_coginiti[0].contains("version 2 is not supported"),
            "{}",
            scan.malformed_coginiti[0]
        );
    }

    #[test]
    fn scans_coginiti_and_foreign_vendors() {
        let scan = scan(&[
            ext("SNOWFLAKE", "{\"warehouse\": \"WH\"}"),
            ext("COGINITI", "{\"v\": 1, \"hidden\": true, \"label\": \"Orders\"}"),
            ext("SNOWFLAKE", "{}"),
            ext("DBT", "{}"),
        ]);
        let coginiti = scan.coginiti.expect("coginiti payload parsed");
        assert_eq!(coginiti.hidden, Some(true));
        assert_eq!(coginiti.label.as_deref(), Some("Orders"));
        assert_eq!(scan.foreign_vendors, vec![("SNOWFLAKE".into(), 2), ("DBT".into(), 1)]);
        assert!(scan.malformed_coginiti.is_empty());
    }

    #[test]
    fn malformed_coginiti_payload_is_reported_not_fatal() {
        let scan = scan(&[ext("coginiti", "not json")]);
        assert!(scan.coginiti.is_none());
        assert_eq!(scan.malformed_coginiti.len(), 1);
    }

    #[test]
    fn non_additive_ref_reads_missing_window_groupings_as_empty() {
        let scan = scan(&[ext(
            "COGINITI",
            "{\"v\":1,\"non_additive\":{\"dimension\":\"balance_date\",\"window_choice\":\"last\"}}",
        )]);
        let non_additive = scan.coginiti.unwrap().non_additive.unwrap();
        assert_eq!(
            non_additive,
            NonAdditiveRef {
                dimension: "balance_date".into(),
                window_choice: "last".into(),
                window_groupings: vec![],
            }
        );
    }

    #[test]
    fn csl_ref_round_trips() {
        let payload = "{\"v\":1,\"csl\":{\"package\":\"pkg/analytics\",\"block\":\"orders\"}}";
        let scan = scan(&[ext("COGINITI", payload)]);
        let csl = scan.coginiti.unwrap().csl.unwrap();
        assert_eq!(csl.package, "pkg/analytics");
        assert_eq!(csl.block, "orders");
    }
}
