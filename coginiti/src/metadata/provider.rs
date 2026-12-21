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

use crate::metadata::SourceMap;
use std::error::Error;

/// Result type for MetadataProvider operations
pub type MetadataProviderResult<T> = Result<T, MetadataProviderError>;

/// Comprehensive error types for metadata operations
#[derive(Debug, thiserror::Error)]
pub enum MetadataProviderError {
    #[error("Semantic layer not found: {layer}")]
    LayerNotFound { layer: String },

    #[error("LayerNotValid: {0}")]
    LayerNotValid(String),

    #[error("Invalid path: {path}")]
    InvalidPath { path: String },

    #[error("Invalid .smdl file {file}: {source}")]
    SmdlParseError {
        file: String,
        source: Box<dyn Error + Send + Sync>,
        span: Option<crate::metadata::Span>,
        diagnostic: Option<SourceDiagnostic>,
    },

    #[error("Duplicate entity '{name}' found in files: {files:?}")]
    DuplicateEntity { name: String, files: Vec<String> },

    #[error("Duplicate domain '{name}' found in files: {files:?}")]
    DuplicateDomain { name: String, files: Vec<String> },

    #[error("Duplicate domain_template '{name}' found in files: {files:?}")]
    DuplicateDomainTemplate { name: String, files: Vec<String> },

    #[error("Entity '{entity}' referenced in relationship but not defined")]
    UnknownEntityReference { entity: String },

    #[error("Invalid entity definition in {file}: {message}")]
    InvalidEntityDefinition {
        file: String,
        message: String,
        span: Option<crate::metadata::Span>,
        diagnostic: Option<SourceDiagnostic>,
    },

    #[error("Invalid tenancy policy in {file}: {message}")]
    InvalidTenancyPolicy {
        file: String,
        message: String,
        span: Option<crate::metadata::Span>,
        diagnostic: Option<SourceDiagnostic>,
    },

    #[error("Invalid domain definition in {file}: {message}")]
    InvalidDomainDefinition {
        file: String,
        message: String,
        span: Option<crate::metadata::Span>,
        diagnostic: Option<SourceDiagnostic>,
    },

    #[error("Invalid connection parameter in {file}: {message}")]
    InvalidConnectionParameter {
        file: String,
        message: String,
        span: Option<crate::metadata::Span>,
        diagnostic: Option<SourceDiagnostic>,
    },

    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("HTTP server error {status}: {message}")]
    HttpServerError { status: u16, message: String },

    /// Mirrors [`crate::error::SemanticError::TenantNotAuthorized`], including why the causes are named
    /// together: the disjunction withholds exactly as much and is true of a misspelt name.
    #[error("tenant '{tenant}' is not available: it does not exist, is disabled, or you have not been granted it. Ask an administrator to grant you access")]
    TenantNotAuthorized { tenant: String },
    /// The Team host rejected a CSL block resolution, for example with
    /// `package_not_found` or `block_not_public`. Diagnostics carry `code`
    /// and `message` verbatim. The `package_` prefix marks package-level
    /// codes and is part of the host contract; lineage anchors diagnostics
    /// by it.
    #[error("CSL block resolution failed ({code}): {message}")]
    CslBlockResolution { code: String, message: String },

    #[error("Invalid server response: {0}")]
    InvalidResponse(String),

    #[error("Internal error: {0}")]
    Internal(String),
}

impl MetadataProviderError {
    pub fn diagnostic(&self) -> Option<&str> {
        match self {
            MetadataProviderError::SmdlParseError { diagnostic, .. }
            | MetadataProviderError::InvalidEntityDefinition { diagnostic, .. }
            | MetadataProviderError::InvalidTenancyPolicy { diagnostic, .. }
            | MetadataProviderError::InvalidDomainDefinition { diagnostic, .. }
            | MetadataProviderError::InvalidConnectionParameter { diagnostic, .. } => {
                diagnostic.as_ref().map(|diagnostic| diagnostic.rendered.as_str())
            }
            _ => None,
        }
    }
}

/// Where a load error points, resolved while the layer's files are at hand:
/// a span alone means nothing once the `SourceMap` is gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceDiagnostic {
    /// `path:line:column` of the offending token.
    pub position: String,
    /// The position and message, then the source line with a caret under the token.
    pub rendered: String,
}

impl SourceDiagnostic {
    /// `None` when `span` lies outside `source_map`.
    pub(super) fn at(source_map: &SourceMap, span: crate::metadata::Span, message: &str) -> Option<Self> {
        let start = source_map.lookup(span.start)?;
        Some(Self {
            position: format!("{}:{}:{}", start.file, start.line, start.column),
            rendered: source_map.render_annotated(span, message),
        })
    }
}

/// The layer loader's functions hang off this type.
pub struct MetadataProvider;
