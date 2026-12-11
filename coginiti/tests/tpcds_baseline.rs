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

//! Ossie TPC-DS baseline (README "Contributing a New Converter", step 5).
//!
//! Runs the canonical `examples/tpcds_semantic_model.yaml` from the `ossie`
//! submodule through both directions and validates the result against the
//! submodule's `core-spec/ossie-schema.json`, so a spec change that the
//! converter does not follow fails here.

use std::path::PathBuf;

use ossie_coginiti::metadata::ossie::export::export;
use ossie_coginiti::metadata::ossie::import::{import, ImportOptions, ImportSuccess};
use ossie_coginiti::metadata::ossie::Severity;
use ossie_coginiti::metadata::MetadataProvider;

fn ossie_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../ossie")
        .join(relative)
}

fn canonical_tpcds() -> Vec<u8> {
    std::fs::read(ossie_path("examples/tpcds_semantic_model.yaml"))
        .expect("the ossie submodule is checked out (git submodule update --init)")
}

fn import_tpcds() -> ImportSuccess {
    let options = ImportOptions {
        database: None,
        platform: String::new(),
        existing_files: Vec::new(),
    };
    import(&canonical_tpcds(), &options).unwrap_or_else(|failure| panic!("{failure:?}"))
}

fn layer_files(success: &ImportSuccess) -> Vec<(String, String)> {
    success
        .files
        .iter()
        .map(|file| (file.relative_path.clone(), file.content.clone()))
        .collect()
}

#[test]
fn every_dataset_becomes_an_entity() {
    let success = import_tpcds();

    let mut paths: Vec<&str> = success.files.iter().map(|file| file.relative_path.as_str()).collect();
    paths.sort();
    assert_eq!(
        paths,
        [
            "customer.smdl",
            "date_dim.smdl",
            "item.smdl",
            "store.smdl",
            "store_sales.smdl"
        ]
    );
}

#[test]
fn dataset_scoped_metric_becomes_a_measure_of_its_dataset() {
    let success = import_tpcds();

    let store_sales = success
        .files
        .iter()
        .find(|file| file.relative_path == "store_sales.smdl")
        .unwrap();
    let start = store_sales
        .content
        .find("measure \"total_quantity\"")
        .expect("total_quantity measure");
    let block = &store_sales.content[start..];
    let block = &block[..block.find("\n  }").unwrap()];
    assert!(block.contains("aggregation_type = \"sum\""), "{block}");
    assert!(block.contains("expr = \"ss_quantity\""), "{block}");
}

/// The canonical example carries SALESFORCE and DBT extensions. `.smdl` has
/// no place for another vendor's extensions, so they are dropped, and the
/// drop is reported rather than silent (README "Known limitations").
#[test]
fn foreign_extensions_are_dropped_with_a_warning() {
    let success = import_tpcds();

    let warning = success
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "foreign_extension_dropped")
        .expect("foreign_extension_dropped warning");
    assert_eq!(warning.severity, Severity::Warning);
    assert!(warning.message.contains("SALESFORCE"), "{}", warning.message);
    assert!(warning.message.contains("DBT"), "{}", warning.message);
}

#[test]
fn round_trip_validates_against_the_core_schema() {
    let success = import_tpcds();
    let mut metadata = MetadataProvider::layer_files_metadata(&layer_files(&success), "").unwrap();
    metadata.catalog_name = "tpcds_retail_model".to_string();

    let exported = export(&metadata).unwrap_or_else(|failure| panic!("{failure:?}"));

    let document: serde_json::Value = serde_yaml_bw::from_str(&exported.yaml).unwrap();
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(ossie_path("core-spec/ossie-schema.json")).unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = validator
        .iter_errors(&document)
        .map(|error| error.to_string())
        .collect();
    assert!(errors.is_empty(), "{errors:#?}");

    let mut datasets: Vec<&str> = document["datasets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|dataset| dataset["name"].as_str().unwrap())
        .collect();
    datasets.sort();
    assert_eq!(datasets, ["customer", "date_dim", "item", "store", "store_sales"]);
    assert_eq!(document["name"], "tpcds_retail_model");
}
