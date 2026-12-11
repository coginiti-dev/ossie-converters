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

//! Apache Ossie converter for Coginiti semantic models (`.smdl`).
//!
//! [`metadata::ossie::import`] turns an Ossie document into `.smdl` file
//! contents; [`metadata::ossie::export`] renders a loaded layer as an Ossie
//! document. The SMDL model, parser and layer loader are a cut-down copy of
//! the ones in the Coginiti semantic layer.

// The code below `metadata` is kept verbatim from the Coginiti semantic
// layer, which does not run clippy with these lints, so that the two stay
// easy to compare.
#![allow(
    clippy::bool_assert_comparison,
    clippy::collapsible_match,
    clippy::derivable_impls,
    clippy::manual_repeat_n,
    clippy::new_without_default,
    clippy::should_implement_trait,
    clippy::too_many_arguments
)]

pub(crate) mod context;
pub(crate) mod error;
pub mod metadata;
pub(crate) mod parsing_common;
pub(crate) mod sql;

/// The SQL parser, under the path the Coginiti semantic layer gives it.
pub(crate) use ::sqlparser;
