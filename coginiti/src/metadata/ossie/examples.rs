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

//! The Ossie documents the interop tests import, by name: the examples of
//! the `ossie` submodule, read in place.

/// The text of the example document `name`.
pub(super) fn example(name: &str) -> &'static str {
    let path = match name {
        "flights" => "ossie/examples/flights.semantic_model.yaml",
        "minimal" => "ossie/examples/minimal.yaml",
        "renamed_fields" => "ossie/examples/renamed_fields.yaml",
        "sap_business_partner" => "ossie/examples/sap_business_partner.semantic_model.yaml",
        "tpcds" => "ossie/examples/tpcds_semantic_model.yaml",
        _ => panic!("no example document named '{name}'"),
    };
    let full = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path);
    let text = std::fs::read_to_string(&full).unwrap_or_else(|error| panic!("{}: {error}", full.display()));
    Box::leak(text.into_boxed_str())
}
