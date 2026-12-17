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

//! Interop tests: import the Ossie documents of the Apache Ossie
//! repository's own examples, authored outside this codebase (see
//! `examples/README.md`). `vendor_fixture_tests` imports the Ossie fixtures
//! of other vendors' converters the same way.
//!
//! The pinned numbers reflect what those documents actually declare. Two
//! recurring skips are deliberate strictness of this importer, not
//! document defects: relationships joining on columns the document never
//! declares as fields are excluded (`relationship_excluded`), and metrics
//! whose expression is not a dataset-anchored aggregate are skipped
//! (`metric_not_importable`).

use crate::metadata::ossie::codes;
use crate::metadata::ossie::examples::example;
use crate::metadata::ossie::import::{import, ImportOptions, ImportSuccess};
use crate::metadata::ossie::Severity;

pub(super) fn run(yaml: &str, platform: &str) -> Result<ImportSuccess, super::import::ImportFailure> {
    import(
        yaml.as_bytes(),
        &ImportOptions {
            database: None,
            platform: platform.to_string(),
            existing_files: Vec::new(),
        },
    )
}

pub(super) struct Expected {
    pub(super) name: &'static str,
    pub(super) yaml: &'static str,
    pub(super) platform: &'static str,
    pub(super) spec: &'static str,
    pub(super) entities: u32,
    pub(super) dimensions: u32,
    pub(super) measures: u32,
    pub(super) relations: u32,
    pub(super) skipped_fields: u32,
    pub(super) skipped_metrics: u32,
    pub(super) skipped_relationships: u32,
    pub(super) codes: &'static [&'static str],
}

pub(super) fn check(expected: Expected) {
    let success = run(expected.yaml, expected.platform).unwrap_or_else(|failure| {
        panic!(
            "{}: import failed: {} {:?}",
            expected.name, failure.failure_reason, failure.diagnostics
        )
    });

    assert_eq!(success.spec_version.as_str(), expected.spec, "{}: spec", expected.name);
    assert_eq!(
        success.files.len() as u32,
        expected.entities,
        "{}: files",
        expected.name
    );
    assert_eq!(
        success.counts.entity_count, expected.entities,
        "{}: entities",
        expected.name
    );
    assert_eq!(
        success.counts.dimension_count, expected.dimensions,
        "{}: dimensions",
        expected.name
    );
    assert_eq!(
        success.counts.measure_count, expected.measures,
        "{}: measures",
        expected.name
    );
    assert_eq!(
        success.counts.relation_count, expected.relations,
        "{}: relations",
        expected.name
    );
    assert_eq!(
        success.counts.skipped_field_count, expected.skipped_fields,
        "{}: skipped fields",
        expected.name
    );
    assert_eq!(
        success.counts.skipped_metric_count, expected.skipped_metrics,
        "{}: skipped metrics",
        expected.name
    );
    assert_eq!(
        success.counts.skipped_relationship_count, expected.skipped_relationships,
        "{}: skipped relationships",
        expected.name
    );

    let mut seen: Vec<&str> = success.diagnostics.iter().map(|d| d.code).collect();
    seen.sort_unstable();
    seen.dedup();
    let mut wanted = expected.codes.to_vec();
    wanted.sort_unstable();
    assert_eq!(seen, wanted, "{}: diagnostic codes", expected.name);
    assert!(
        success.diagnostics.iter().all(|d| d.severity != Severity::Error),
        "{}: no error diagnostics on success",
        expected.name
    );
}

#[test]
fn imports_the_tpcds_document() {
    check(Expected {
        name: "tpcds",
        yaml: example("tpcds"),
        platform: "postgres",
        spec: "0.3.0.dev0",
        entities: 5,
        dimensions: 32,
        // includes store_sales.total_quantity, a dataset-scoped metric
        measures: 10,
        relations: 4,
        skipped_fields: 0,
        // cumulative_sales, brand_rank_in_store, monthly_sales_change: window
        // functions over aggregates, not a dataset-anchored aggregate
        skipped_metrics: 3,
        skipped_relationships: 0,
        codes: &[
            codes::DATABASE_UNVERIFIED,
            codes::DROPPED_IS_TIME,
            codes::DROPPED_MODEL_METADATA,
            codes::LOSSY_DATATYPE,
            codes::DROPPED_UNIQUE_KEYS,
            codes::FOREIGN_EXTENSION_DROPPED,
            codes::METRIC_DECOMPOSED,
            codes::METRIC_NOT_IMPORTABLE,
        ],
    });
}

#[test]
fn imports_the_minimal_document_written_in_portable_sql() {
    check(Expected {
        name: "minimal",
        yaml: example("minimal"),
        platform: "postgres",
        spec: "0.3.0.dev0",
        entities: 1,
        dimensions: 1,
        measures: 1,
        relations: 0,
        skipped_fields: 0,
        skipped_metrics: 0,
        skipped_relationships: 0,
        codes: &[
            codes::DATABASE_UNVERIFIED,
            codes::DROPPED_MODEL_METADATA,
            codes::LOSSY_DATATYPE,
        ],
    });
}

#[test]
fn imports_the_flights_document() {
    check(Expected {
        name: "flights",
        yaml: example("flights"),
        platform: "postgres",
        spec: "0.3.0.dev0",
        // fields only, every expression in portable `sql`, no datatype
        entities: 6,
        dimensions: 51,
        measures: 0,
        relations: 0,
        skipped_fields: 0,
        skipped_metrics: 0,
        skipped_relationships: 0,
        codes: &[codes::DATABASE_UNVERIFIED, codes::LOSSY_DATATYPE],
    });
}

#[test]
fn imports_the_renamed_fields_document() {
    // Keys, relationship columns and metric expressions name the fields, not
    // the source columns. smdl resolves a measure's bare name to the
    // dimension first, so `SUM(orders.total_usd)` keeps the field's meaning.
    check(Expected {
        name: "renamed_fields",
        yaml: example("renamed_fields"),
        platform: "postgres",
        spec: "0.3.0.dev0",
        entities: 2,
        dimensions: 8,
        measures: 4,
        relations: 1,
        skipped_fields: 0,
        skipped_metrics: 0,
        skipped_relationships: 0,
        codes: &[
            codes::DATABASE_UNVERIFIED,
            codes::DROPPED_IS_TIME,
            codes::DROPPED_MODEL_METADATA,
            codes::LOSSY_DATATYPE,
        ],
    });
}

#[test]
fn imports_the_sap_business_partner_document() {
    check(Expected {
        name: "sap_business_partner",
        yaml: example("sap_business_partner"),
        platform: "postgres",
        spec: "0.3.0.dev0",
        entities: 3,
        dimensions: 11,
        measures: 0,
        relations: 0,
        skipped_fields: 0,
        skipped_metrics: 0,
        skipped_relationships: 0,
        codes: &[codes::DROPPED_MODEL_METADATA],
    });
}
