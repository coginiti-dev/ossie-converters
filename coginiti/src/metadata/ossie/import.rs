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

//! Ossie → `.smdl` import conversion.
//!
//! Stateless pipeline per the design doc: YAML parse → schema validation
//! → pre-checks (names, collisions, database mismatch) → translation →
//! parse-back self-check. Errors block the whole import; everything lossy
//! or skipped degrades gracefully and is reported through diagnostics.

use crate::metadata::ossie::extensions::{self, PolicyBlock};
use crate::metadata::ossie::model::{
    AiContext, Cardinality, Dataset, Expression, Field, Metric, OssieDataType, OssieDialect, Relationship,
    SemanticModel, Source, StructuredSource,
};
use crate::metadata::ossie::schema::{self, SchemaError, SpecVersion};
use crate::metadata::ossie::smdl_write::{self, DimensionOut, EntityOut, MeasureOut, NonAdditiveOut, RelationshipOut};
use crate::metadata::ossie::{codes, Diagnostic, Severity};
use crate::metadata::{MetadataProvider, MetadataProviderError};
use crate::parsing_common::sql_expression::parse_expression;
use crate::sqlparser::ast as SqlAst;
use indexmap::IndexMap;
use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

/// Project context for an import: what Team knows about the target.
#[derive(Debug, Clone, Default)]
pub struct ImportOptions {
    /// Top-level namespace of the target connection (database / catalog /
    /// project). `None` skips the database-mismatch check.
    pub database: Option<String>,
    /// Target platform (e.g. "snowflake"); selects the preferred
    /// expression dialect, with `ANSI_SQL` then the `sql` key as fallback.
    pub platform: String,
    /// Current `.smdl` files of the layer that contains the target folder
    /// (empty when the folder is not inside a declared layer). The
    /// self-check runs on their union with the generated files, since a
    /// layer is one entity namespace.
    pub existing_files: Vec<LayerFile>,
}

/// One `.smdl` file of a layer folder: generated files are relative to
/// the import target folder, existing files carry the path Team stores
/// them under (informational — used in diagnostics only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerFile {
    pub relative_path: String,
    pub content: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportCounts {
    pub entity_count: u32,
    pub dimension_count: u32,
    pub measure_count: u32,
    pub relation_count: u32,
    pub skipped_field_count: u32,
    pub skipped_metric_count: u32,
    pub skipped_relationship_count: u32,
}

#[derive(Debug)]
pub struct ImportSuccess {
    pub files: Vec<LayerFile>,
    pub counts: ImportCounts,
    pub diagnostics: Vec<Diagnostic>,
    /// Spec version the document declared and was validated against.
    pub spec_version: SpecVersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportFailureStage {
    YamlParse,
    SchemaValidation,
    DatabaseMismatch,
    SemanticValidation,
}

#[derive(Debug)]
pub struct ImportFailure {
    pub stage: ImportFailureStage,
    pub failure_reason: String,
    pub failing_dataset: Option<String>,
    pub diagnostics: Vec<Diagnostic>,
}

impl ImportFailure {
    fn new(stage: ImportFailureStage, reason: impl Into<String>) -> Self {
        ImportFailure {
            stage,
            failure_reason: reason.into(),
            failing_dataset: None,
            diagnostics: Vec::new(),
        }
    }
}

/// Carry the findings gathered before a blocking failure onto it: they are
/// what explains the failure.
fn with_gathered(mut failure: ImportFailure, gathered: Vec<Diagnostic>) -> ImportFailure {
    failure.diagnostics.extend(gathered);
    crate::metadata::ossie::elide_extra_diagnostics(&mut failure.diagnostics);
    failure
}

/// Convert an Ossie YAML document into generated `.smdl` files.
pub fn import(yaml: &[u8], options: &ImportOptions) -> Result<ImportSuccess, ImportFailure> {
    let (models, spec_version) = parse_and_validate(yaml)?;
    let mut diagnostics = Vec::new();

    check_names(&models)?;
    if let Err(failure) = check_sources(&models, options, &mut diagnostics) {
        return Err(with_gathered(failure, diagnostics));
    }

    // Only a 0.1.1 document can hold more than one model.
    let multi_model = models.len() > 1;
    let mut files = Vec::new();
    let mut policies = Vec::new();
    let mut counts = ImportCounts::default();
    // Resolved once: metric expressions parse with the platform's own
    // dialect (generic fallback), mirroring the export path.
    let dialect = crate::metadata::ossie::ExpressionDialect::for_platform(&options.platform);

    for model in &models {
        let model_scope = multi_model.then_some(model.name.as_str());
        if let Some(blocks) = extensions::scan(&model.nonportable_extensions)
            .coginiti
            .and_then(|payload| payload.access_policy)
        {
            policies.push((model_scope, blocks));
        }
        let entities = translate_model(
            model,
            model_scope,
            options,
            dialect.dialect(),
            &mut counts,
            &mut diagnostics,
        );
        for entity in entities.values() {
            counts.entity_count += 1;
            counts.dimension_count += entity.dimensions.len() as u32;
            counts.measure_count += entity.measures.len() as u32;
            counts.relation_count += entity.relationships.len() as u32;
            let relative_path = match model_scope {
                Some(model_name) => format!("{}/{}.smdl", model_name, entity.name),
                None => format!("{}.smdl", entity.name),
            };
            files.push(LayerFile {
                relative_path,
                content: smdl_write::render_entity(entity),
            });
        }
    }

    if let Err(failure) = self_check(&files, &options.existing_files, &options.platform) {
        return Err(with_gathered(failure, diagnostics));
    }
    for (model_scope, blocks) in policies {
        files = restore_access_policy(&blocks, model_scope, files, options, &mut diagnostics);
    }

    crate::metadata::ossie::elide_extra_diagnostics(&mut diagnostics);
    Ok(ImportSuccess {
        files,
        counts,
        diagnostics,
        spec_version,
    })
}

// ---------------------------------------------------------------------------
// Parse and validate
// ---------------------------------------------------------------------------

/// The document's semantic models, whichever shape its version prescribes:
/// always one for 0.3.0.dev0, one or more for 0.1.1.
fn parse_and_validate(yaml: &[u8]) -> Result<(Vec<SemanticModel>, SpecVersion), ImportFailure> {
    // The reader's default limits refuse alias expansion that multiplies
    // content, recursion past 128 levels, and duplicate keys.
    let json_value: serde_json::Value = serde_yaml_bw::from_slice(yaml).map_err(|error| {
        let mut failure = ImportFailure::new(ImportFailureStage::YamlParse, format!("not parseable YAML: {error}"));
        failure.diagnostics.push(Diagnostic::new(
            Severity::Error,
            codes::YAML_PARSE_ERROR,
            error.to_string(),
        ));
        failure
    })?;

    let spec_version = match schema::validate(&json_value) {
        Ok(version) => version,
        Err(SchemaError::MissingVersion) => {
            let mut failure = ImportFailure::new(
                ImportFailureStage::SchemaValidation,
                "document has no `version` field".to_string(),
            );
            failure.diagnostics.push(Diagnostic::new(
                Severity::Error,
                codes::SCHEMA_VIOLATION,
                "`version` is required and must be a string",
            ));
            return Err(failure);
        }
        Err(SchemaError::UnsupportedVersion { version }) => {
            // Coginiti 26.10 exported the draft upstream later dropped.
            let hint = match version.as_str() {
                "0.2.0.dev0" => "; Ossie never released 0.2.0, export the layer again to get a 0.3.0.dev0 document",
                _ => "",
            };
            let reason = format!(
                "unsupported Ossie spec version '{}' (supported: {}){}",
                version,
                schema::SpecVersion::SUPPORTED.join(", "),
                hint
            );
            let mut failure = ImportFailure::new(ImportFailureStage::SchemaValidation, reason.clone());
            failure
                .diagnostics
                .push(Diagnostic::new(Severity::Error, codes::UNSUPPORTED_VERSION, reason));
            return Err(failure);
        }
        Err(SchemaError::WrappedModel) => {
            let mut failure = ImportFailure::new(
                ImportFailureStage::SchemaValidation,
                "a 0.3.0.dev0 document holds one semantic model at its root, not under `semantic_model`",
            );
            failure.diagnostics.push(Diagnostic::new(
                Severity::Error,
                codes::WRAPPED_SEMANTIC_MODEL,
                "the document uses the `semantic_model` wrapper that Ossie 0.3.0.dev0 no longer accepts: \
                 move the model's properties (`name`, `datasets`, ...) to the document root, and put each \
                 further model in a document of its own",
            ));
            return Err(failure);
        }
        Err(SchemaError::Violations { violations, more, .. }) => {
            let reported = violations.len();
            let mut failure = ImportFailure::new(
                ImportFailureStage::SchemaValidation,
                match more {
                    true => format!("document failed Ossie schema validation (first {reported} violations reported)"),
                    false => format!("document failed Ossie schema validation ({reported} violations)"),
                },
            );
            failure.diagnostics = violations
                .into_iter()
                .map(|violation| {
                    Diagnostic::new(
                        Severity::Error,
                        codes::SCHEMA_VIOLATION,
                        format!("{}: {}", violation.instance_path, violation.message),
                    )
                })
                .collect();
            return Err(failure);
        }
    };

    let models = schema::models(spec_version, json_value).map_err(|error| {
        ImportFailure::new(
            ImportFailureStage::SchemaValidation,
            format!("schema-valid document failed to deserialize (converter bug): {error}"),
        )
    })?;
    Ok((models, spec_version))
}

// ---------------------------------------------------------------------------
// Pre-checks: names, collisions, sources
// ---------------------------------------------------------------------------

/// A name that must become a file or directory name. Catalog assets sync to
/// disk on every client platform, and the Windows rules set the bar.
pub(crate) fn invalid_name_reason(name: &str) -> Option<&'static str> {
    const WINDOWS_RESERVED_CHARS: [char; 7] = ['<', '>', '"', '|', '?', '*', ':'];
    const WINDOWS_DEVICE_NAMES: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1",
        "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    // Windows matches device names before the first dot: `con.smdl` is `CON`.
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();

    if name.trim().is_empty() {
        Some("name is empty")
    } else if name.contains('/') || name.contains('\\') {
        Some("name contains a path separator")
    } else if name.contains(WINDOWS_RESERVED_CHARS) {
        Some("name contains a character that is not allowed in file names (< > \" | ? * :)")
    } else if name.chars().any(char::is_control) {
        Some("name contains a control character")
    } else if name == "." || name == ".." {
        Some("name is a reserved path component")
    } else if name.ends_with('.') || name.ends_with(' ') {
        Some("name ends with a dot or a space")
    } else if WINDOWS_DEVICE_NAMES.contains(&stem.as_str()) {
        Some("name is a reserved device name on Windows")
    } else {
        None
    }
}

/// A name that becomes an smdl identifier. These are spliced unquoted into
/// the relationship join and the composite-metric formula, and nothing parses
/// those during import: the self-check resolves a relationship target by
/// splitting on `=` and `.`, so a bad name only fails at query time.
pub(crate) fn invalid_identifier_reason(name: &str) -> Option<&'static str> {
    let mut chars = name.chars();
    match chars.next() {
        None => Some("name is empty"),
        Some(first) if !first.is_alphabetic() && first != '_' => Some("name must start with a letter or an underscore"),
        Some(_) if !chars.all(|c| c.is_alphanumeric() || c == '_') => {
            Some("name must hold only letters, digits and underscores")
        }
        Some(_) => None,
    }
}

/// The canonical smdl spelling. The parser accepts several.
fn canonical_join_type(join_type: crate::metadata::types::JoinType) -> String {
    match join_type {
        crate::metadata::types::JoinType::OneToOne => "one_to_one",
        crate::metadata::types::JoinType::OneToMany => "one_to_many",
        crate::metadata::types::JoinType::ManyToOne => "many_to_one",
    }
    .to_string()
}

/// The name to write for a measure or a relationship. A restored
/// `original_name` arrives after `check_names` has run yet is spliced in just
/// like the document's own, so it is checked here and falls back to it.
fn restored_name(
    original: Option<&str>,
    fallback: &str,
    subject: &str,
    model_scope: Option<&str>,
    diagnostics: &mut Vec<Diagnostic>,
) -> String {
    let Some(original) = original else {
        return fallback.to_string();
    };
    match invalid_identifier_reason(original) {
        None => original.to_string(),
        Some(reason) => {
            diagnostics.push(
                Diagnostic::new(
                    Severity::Warning,
                    codes::MALFORMED_COGINITI_EXTENSION,
                    format!(
                        "{subject} '{fallback}': COGINITI extension original_name '{original}' \
                         was ignored: {reason}"
                    ),
                )
                .with_model(model_scope)
                .with_item(fallback),
            );
            fallback.to_string()
        }
    }
}

fn check_names(models: &[SemanticModel]) -> Result<(), ImportFailure> {
    // The 0.1.1 schema puts no `minItems` on `semantic_model`, so a document
    // with none would import as a success with an empty file set.
    if models.is_empty() {
        return Err(semantic_failure(
            codes::SCHEMA_VIOLATION,
            "the document declares no semantic model (Ossie requires at least one)".to_string(),
            None,
        ));
    }
    // Model names become folder names in a catalog that compares names
    // case-insensitively. The check does not depend on how many models the
    // document holds: a single model's name is unused today, but gating the
    // check on the model count makes one name legal alone and illegal the
    // moment a second model joins the document. Same name, same answer.
    let mut model_names: HashSet<String> = HashSet::new();
    let mut dataset_owner: HashMap<String, (String, String)> = HashMap::new();

    for model in models {
        if let Some(reason) = invalid_name_reason(&model.name) {
            return Err(semantic_failure(
                codes::INVALID_NAME,
                format!("semantic model '{}' cannot become a folder: {}", model.name, reason),
                None,
            ));
        }
        if !model_names.insert(model.name.to_lowercase()) {
            return Err(semantic_failure(
                codes::DUPLICATE_NAME,
                format!(
                    "duplicate semantic model name '{}' (folder names are case-insensitive)",
                    model.name
                ),
                None,
            ));
        }
        let mut field_names: HashSet<(&str, &str)> = HashSet::new();
        for dataset in &model.datasets {
            if let Some(reason) = invalid_name_reason(&dataset.name) {
                return Err(semantic_failure(
                    codes::INVALID_NAME,
                    format!("dataset '{}' cannot become an entity file: {}", dataset.name, reason),
                    Some(&dataset.name),
                ));
            }
            if let Some(reason) = invalid_identifier_reason(&dataset.name) {
                return Err(semantic_failure(
                    codes::INVALID_NAME,
                    format!("dataset '{}' cannot become an entity: {}", dataset.name, reason),
                    Some(&dataset.name),
                ));
            }
            // A layer is one merged entity namespace regardless of folder
            // structure, so dataset names must be unique across models too —
            // case-insensitively, because the generated file names land in a
            // catalog whose name uniqueness is case-insensitive.
            if let Some((owner_name, owner_model)) =
                dataset_owner.insert(dataset.name.to_lowercase(), (dataset.name.clone(), model.name.clone()))
            {
                let reason = if owner_name == dataset.name {
                    format!(
                        "dataset '{}' is defined in both semantic model '{}' and '{}'",
                        dataset.name, owner_model, model.name
                    )
                } else {
                    format!(
                        "dataset '{}' collides with dataset '{}' (entity file names are \
                         case-insensitive in the catalog)",
                        dataset.name, owner_name
                    )
                };
                return Err(semantic_failure(codes::DUPLICATE_NAME, reason, Some(&dataset.name)));
            }
            for field in &dataset.fields {
                if let Some(reason) = invalid_identifier_reason(&field.name) {
                    return Err(semantic_failure(
                        codes::INVALID_NAME,
                        format!(
                            "field '{}' in dataset '{}' cannot become a dimension: {}",
                            field.name, dataset.name, reason
                        ),
                        Some(&dataset.name),
                    ));
                }
                if !field_names.insert((&dataset.name, &field.name)) {
                    return Err(semantic_failure(
                        codes::DUPLICATE_NAME,
                        format!("duplicate field '{}' in dataset '{}'", field.name, dataset.name),
                        Some(&dataset.name),
                    ));
                }
            }
            // A dataset's fields and metrics share one namespace. Metric
            // expressions resolve field names without regard to case, so a
            // metric may not repeat a name in another case either.
            let mut namespace: HashSet<String> = dataset.fields.iter().map(|f| f.name.to_lowercase()).collect();
            for metric in &dataset.metrics {
                if let Some(reason) = invalid_identifier_reason(&metric.name) {
                    return Err(semantic_failure(
                        codes::INVALID_NAME,
                        format!(
                            "metric '{}' in dataset '{}' cannot become a measure: {}",
                            metric.name, dataset.name, reason
                        ),
                        Some(&dataset.name),
                    ));
                }
                if !namespace.insert(metric.name.to_lowercase()) {
                    return Err(semantic_failure(
                        codes::DUPLICATE_NAME,
                        format!(
                            "metric '{}' in dataset '{}' repeats the name of another field or metric",
                            metric.name, dataset.name
                        ),
                        Some(&dataset.name),
                    ));
                }
            }
        }
        for metric in &model.metrics {
            if let Some(reason) = invalid_identifier_reason(&metric.name) {
                return Err(semantic_failure(
                    codes::INVALID_NAME,
                    format!("metric '{}' cannot become a measure: {}", metric.name, reason),
                    None,
                ));
            }
        }
        for relationship in &model.relationships {
            if let Some(reason) = invalid_identifier_reason(&relationship.name) {
                return Err(semantic_failure(
                    codes::INVALID_NAME,
                    format!(
                        "relationship '{}' cannot become a relationship block: {}",
                        relationship.name, reason
                    ),
                    None,
                ));
            }
        }
    }
    Ok(())
}

fn semantic_failure(code: &'static str, reason: String, failing_dataset: Option<&str>) -> ImportFailure {
    let mut failure = ImportFailure::new(ImportFailureStage::SemanticValidation, reason.clone());
    failure.failing_dataset = failing_dataset.map(str::to_string);
    let mut diagnostic = Diagnostic::new(Severity::Error, code, reason);
    if let Some(dataset) = failing_dataset {
        diagnostic = diagnostic.with_dataset(dataset);
    }
    failure.diagnostics.push(diagnostic);
    failure
}

/// Physical binding of a dataset, classified from its `source` string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SourceKind {
    Table {
        database: Option<String>,
        schema: Option<String>,
        table: String,
    },
    Query(String),
    /// No source at all. The schema puts no `minLength` on `Dataset.source`
    /// and the smdl loader accepts an empty `query`.
    Empty,
    /// A structured table source with more name parts than an entity holds.
    TooManyParts(usize),
}

/// Classifies a dataset's `source`. A structured table identifier names
/// database, schema and table outermost first; its parts are names as
/// stored, so they are kept whole, even when they contain `.`.
pub(crate) fn source_kind(source: &Source) -> SourceKind {
    match source {
        Source::Text(text) => classify_source(text),
        Source::Structured(StructuredSource::Table { identifier }) => match identifier.as_slice() {
            [table] => SourceKind::Table {
                database: None,
                schema: None,
                table: table.clone(),
            },
            [schema, table] => SourceKind::Table {
                database: None,
                schema: Some(schema.clone()),
                table: table.clone(),
            },
            [database, schema, table] => SourceKind::Table {
                database: Some(database.clone()),
                schema: Some(schema.clone()),
                table: table.clone(),
            },
            [] => SourceKind::Empty,
            parts => SourceKind::TooManyParts(parts.len()),
        },
    }
}

/// A source of 1–3 dot-separated identifiers is a table reference;
/// anything else is a query.
pub(crate) fn classify_source(source: &str) -> SourceKind {
    if source.trim().is_empty() {
        return SourceKind::Empty;
    }
    // A single token that is a SQL query starter is a degenerate query,
    // not a table named like a keyword.
    if ["select", "with"].contains(&source.trim().to_ascii_lowercase().as_str()) {
        return SourceKind::Query(source.to_string());
    }
    let parts: Vec<&str> = source.split('.').collect();
    // `-` is accepted because BigQuery project ids contain hyphens
    // (`my-project.dataset.table`); codegen quotes identifiers per
    // dialect, so hyphenated names survive downstream.
    // A part may be quoted; codegen re-quotes per dialect.
    fn unquote(part: &str) -> &str {
        let trimmed = part.trim();
        for quote in ['"', '`'] {
            if trimmed.len() >= 2 && trimmed.starts_with(quote) && trimmed.ends_with(quote) {
                return &trimmed[1..trimmed.len() - 1];
            }
        }
        trimmed
    }
    let identifier_like = |part: &&str| {
        let part = &unquote(part);
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$' || c == '-')
    };
    if (1..=3).contains(&parts.len()) && parts.iter().all(identifier_like) {
        match parts.as_slice() {
            [table] => SourceKind::Table {
                database: None,
                schema: None,
                table: unquote(table).to_string(),
            },
            [schema, table] => SourceKind::Table {
                database: None,
                schema: Some(unquote(schema).to_string()),
                table: unquote(table).to_string(),
            },
            [database, schema, table] => SourceKind::Table {
                database: Some(unquote(database).to_string()),
                schema: Some(unquote(schema).to_string()),
                table: unquote(table).to_string(),
            },
            _ => unreachable!("length checked above"),
        }
    } else {
        SourceKind::Query(source.to_string())
    }
}

/// Why a recorded CSL ref is unusable. `convert_smdl_entity` rejects an empty
/// or padded package or block, which would fail the whole import.
fn csl_ref_reason(csl: &extensions::CslRef) -> Option<&'static str> {
    if csl.package.trim().is_empty() || csl.block.trim().is_empty() {
        Some("package and block must both be set")
    } else if csl.package.trim() != csl.package || csl.block.trim() != csl.block {
        Some("package and block must not be padded with whitespace")
    } else {
        None
    }
}

fn check_sources(
    models: &[SemanticModel],
    options: &ImportOptions,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), ImportFailure> {
    let multi_model = models.len() > 1;
    for model in models {
        let model_scope = multi_model.then_some(model.name.as_str());
        for dataset in &model.datasets {
            // A COGINITI csl ref replaces the physical source entirely
            // during translation, so the source string it was exported
            // with is never used and must not fail the import. A ref the
            // translation will refuse is not exempt: its fallback source is.
            if extensions::scan(&dataset.nonportable_extensions)
                .coginiti
                .is_some_and(|coginiti| coginiti.csl.is_some_and(|csl| csl_ref_reason(&csl).is_none()))
            {
                continue;
            }
            match source_kind(&dataset.source) {
                SourceKind::TooManyParts(parts) => {
                    let reason = format!(
                        "dataset '{}' names a table with {parts} name parts; at most 3 \
                         (database, schema, table) can be imported",
                        dataset.name
                    );
                    let mut failure = ImportFailure::new(ImportFailureStage::SemanticValidation, reason.clone());
                    failure.failing_dataset = Some(dataset.name.clone());
                    failure.diagnostics.push(
                        Diagnostic::new(Severity::Error, codes::SOURCE_NOT_IMPORTABLE, reason)
                            .with_model(model_scope)
                            .with_dataset(&dataset.name),
                    );
                    return Err(failure);
                }
                SourceKind::Empty => {
                    let reason = format!("dataset '{}' has an empty source", dataset.name);
                    let mut failure = ImportFailure::new(ImportFailureStage::SemanticValidation, reason.clone());
                    failure.failing_dataset = Some(dataset.name.clone());
                    failure.diagnostics.push(
                        Diagnostic::new(Severity::Error, codes::SOURCE_NOT_IMPORTABLE, reason)
                            .with_model(model_scope)
                            .with_dataset(&dataset.name),
                    );
                    return Err(failure);
                }
                SourceKind::Table {
                    database: Some(source_database),
                    ..
                } => match &options.database {
                    // Comparison is case-insensitive: platforms disagree on
                    // identifier case folding and the YAML author's casing
                    // is not evidence of a different database.
                    Some(project_database) if !source_database.eq_ignore_ascii_case(project_database) => {
                        let reason = format!(
                            "dataset '{}' references database '{}' but the project connection uses '{}'",
                            dataset.name, source_database, project_database
                        );
                        let mut failure = ImportFailure::new(ImportFailureStage::DatabaseMismatch, reason.clone());
                        failure.failing_dataset = Some(dataset.name.clone());
                        failure.diagnostics.push(
                            Diagnostic::new(Severity::Error, codes::DATABASE_MISMATCH, reason)
                                .with_model(model_scope)
                                .with_dataset(&dataset.name),
                        );
                        return Err(failure);
                    }
                    Some(_) => {}
                    None => diagnostics.push(
                        Diagnostic::new(
                            Severity::Warning,
                            codes::DATABASE_UNVERIFIED,
                            format!(
                                "dataset '{}' references database '{}' but the project connection \
                                 database is unknown; the reference was not verified",
                                dataset.name, source_database
                            ),
                        )
                        .with_model(model_scope)
                        .with_dataset(&dataset.name),
                    ),
                },
                SourceKind::Table { .. } => {}
                SourceKind::Query(_) => diagnostics.push(
                    Diagnostic::new(
                        Severity::Info,
                        codes::QUERY_SOURCE_UNCHECKED,
                        format!(
                            "dataset '{}' is backed by a query, so the database it reads is not checked \
                             against the project connection",
                            dataset.name
                        ),
                    )
                    .with_model(model_scope)
                    .with_dataset(&dataset.name),
                ),
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Translation
// ---------------------------------------------------------------------------

fn translate_model(
    model: &SemanticModel,
    model_scope: Option<&str>,
    options: &ImportOptions,
    dialect: &dyn crate::sqlparser::dialect::Dialect,
    counts: &mut ImportCounts,
    diagnostics: &mut Vec<Diagnostic>,
) -> IndexMap<String, EntityOut> {
    if model.description.is_some() || model.ai_context.is_some() {
        diagnostics.push(
            Diagnostic::new(
                Severity::Info,
                codes::DROPPED_MODEL_METADATA,
                format!(
                    "semantic model '{}': model-level description/ai_context have no .smdl equivalent \
                     and were dropped",
                    model.name
                ),
            )
            .with_model(model_scope),
        );
    }
    report_extensions(
        &extensions::scan(&model.nonportable_extensions),
        model_scope,
        None,
        None,
        diagnostics,
    );

    let mut entities: IndexMap<String, EntityOut> = IndexMap::new();
    // Field names that existed in the source but were skipped, per dataset —
    // drives the primary-key and relationship cascades.
    let mut skipped_fields: HashMap<String, HashSet<String>> = HashMap::new();

    for dataset in &model.datasets {
        let (entity, skipped) = translate_dataset(dataset, model_scope, options, dialect, counts, diagnostics);
        skipped_fields.insert(dataset.name.clone(), skipped);
        entities.insert(dataset.name.clone(), entity);
    }

    // Per unkeyed dataset, the relationships joining to it: one note each.
    let mut unkeyed: IndexMap<String, Vec<String>> = IndexMap::new();
    for relationship in &model.relationships {
        translate_relationship(
            relationship,
            &model.datasets,
            model_scope,
            dialect,
            &mut entities,
            &skipped_fields,
            &mut unkeyed,
            counts,
            diagnostics,
        );
    }
    for (dataset, relationships) in &unkeyed {
        let joins = match relationships.as_slice() {
            [relationship] => format!("relationship '{relationship}'"),
            _ => format!("relationships '{}'", relationships.join("', '")),
        };
        let mut diagnostic = Diagnostic::new(
            Severity::Warning,
            codes::RELATIONSHIP_TARGET_NOT_KEY,
            format!(
                "dataset '{dataset}' declares no primary or unique key, so {joins} joining to it may fan out; \
                 declare its key if the join columns identify a row"
            ),
        )
        .with_model(model_scope)
        .with_dataset(dataset);
        if let [relationship] = relationships.as_slice() {
            diagnostic = diagnostic.with_item(relationship);
        }
        diagnostics.push(diagnostic);
    }

    report_untyped_fields(model, model_scope, diagnostics);
    let index = ModelIndex::build(&entities, dialect);
    // Dataset-scoped metrics first: they belong to their dataset, so a
    // model-scoped metric of the same name is the one that collides. A
    // cumulative measure needs its base measure, which may come later in the
    // document, so the metrics restoring one are translated last.
    let scoped = model
        .datasets
        .iter()
        .flat_map(|dataset| dataset.metrics.iter().map(move |metric| (Some(dataset), metric)));
    let (cumulative, others): (Vec<_>, Vec<_>) = scoped
        .chain(model.metrics.iter().map(|metric| (None, metric)))
        .partition(|(_, metric)| restores_cumulative(metric));
    for (dataset, metric) in others.into_iter().chain(cumulative) {
        let first = diagnostics.len();
        translate_metric(
            metric,
            dataset,
            model_scope,
            options,
            &index,
            &mut entities,
            counts,
            diagnostics,
        );
        if let Some(dataset) = dataset {
            for diagnostic in &mut diagnostics[first..] {
                diagnostic.dataset.get_or_insert_with(|| dataset.name.clone());
            }
        }
    }

    entities
}

/// Whether a metric carries the COGINITI `cumulative` key.
fn restores_cumulative(metric: &Metric) -> bool {
    extensions::scan(&metric.nonportable_extensions)
        .coginiti
        .is_some_and(|coginiti| coginiti.cumulative.is_some())
}

/// A `0.1.1` document carries no `datatype`, so everything is typed `text`, a
/// `sum` measure included; Coginiti exports a hidden field without one. Reported
/// once per model, naming the first few.
fn report_untyped_fields(model: &SemanticModel, model_scope: Option<&str>, diagnostics: &mut Vec<Diagnostic>) {
    const NAMED: usize = 5;
    let hidden = |extensions: &[crate::metadata::ossie::model::NonportableExtension]| {
        extensions::scan(extensions)
            .coginiti
            .is_some_and(|coginiti| coginiti.hidden == Some(true))
    };
    let fields = model.datasets.iter().flat_map(|dataset| {
        dataset
            .fields
            .iter()
            .filter(|field| field.datatype.is_none())
            .map(move |field| match hidden(&field.nonportable_extensions) {
                true => format!("hidden field '{}.{}'", dataset.name, field.name),
                false => format!("field '{}.{}'", dataset.name, field.name),
            })
    });
    let dataset_metrics = model.datasets.iter().flat_map(|dataset| {
        dataset
            .metrics
            .iter()
            .filter(|metric| metric.datatype.is_none())
            .map(move |metric| format!("metric '{}.{}'", dataset.name, metric.name))
    });
    let model_metrics = model
        .metrics
        .iter()
        .filter(|metric| metric.datatype.is_none())
        .map(|metric| format!("metric '{}'", metric.name));
    let untyped: Vec<String> = fields.chain(dataset_metrics).chain(model_metrics).collect();
    if untyped.is_empty() {
        return;
    }
    let mut named = untyped.iter().take(NAMED).cloned().collect::<Vec<_>>().join(", ");
    if untyped.len() > NAMED {
        named.push_str(&format!(" and {} more", untyped.len() - NAMED));
    }
    diagnostics.push(
        Diagnostic::new(
            Severity::Warning,
            codes::LOSSY_DATATYPE,
            format!(
                "{named} {} no datatype and {} typed as text; a number or date typed as text sorts and \
                 compares as text",
                if untyped.len() == 1 { "declares" } else { "declare" },
                if untyped.len() == 1 { "was" } else { "were" }
            ),
        )
        .with_model(model_scope),
    );
}

fn translate_dataset(
    dataset: &Dataset,
    model_scope: Option<&str>,
    options: &ImportOptions,
    dialect: &dyn crate::sqlparser::dialect::Dialect,
    counts: &mut ImportCounts,
    diagnostics: &mut Vec<Diagnostic>,
) -> (EntityOut, HashSet<String>) {
    let scan = extensions::scan(&dataset.nonportable_extensions);
    report_extensions(&scan, model_scope, Some(&dataset.name), None, diagnostics);
    let coginiti = scan.coginiti.unwrap_or_default();

    let mut entity = EntityOut {
        name: dataset.name.clone(),
        label: coginiti.label.clone(),
        description: dataset.description.clone(),
        ..Default::default()
    };

    // A CSL ref recorded on export wins over the resolved physical source
    // it was exported with: restoring the authored binding is the point.
    // A ref the provider would reject degrades to that source instead.
    let usable_csl = coginiti.csl.as_ref().filter(|csl| match csl_ref_reason(csl) {
        None => true,
        Some(reason) => {
            diagnostics.push(
                Diagnostic::new(
                    Severity::Warning,
                    codes::MALFORMED_COGINITI_EXTENSION,
                    format!(
                        "dataset '{}': COGINITI extension csl was ignored ({reason}); \
                         the document's own source was used instead",
                        dataset.name
                    ),
                )
                .with_model(model_scope)
                .with_dataset(&dataset.name),
            );
            false
        }
    });
    if let Some(csl) = usable_csl {
        entity.csl_package = Some(csl.package.clone());
        entity.csl_block = Some(csl.block.clone());
    } else {
        match source_kind(&dataset.source) {
            SourceKind::Table { schema, table, .. } => {
                entity.schema_name = schema;
                entity.table_name = Some(table);
            }
            SourceKind::Query(query) => entity.query = Some(query),
            SourceKind::Empty | SourceKind::TooManyParts(_) => {
                unreachable!("source rejected in check_sources")
            }
        }
    }

    entity.synonyms = take_synonyms(
        dataset.ai_context.as_ref(),
        model_scope,
        Some(&dataset.name),
        None,
        diagnostics,
    );

    if !dataset.unique_keys.is_empty() {
        diagnostics.push(
            Diagnostic::new(
                Severity::Warning,
                codes::DROPPED_UNIQUE_KEYS,
                format!(
                    "dataset '{}': {} unique key definition(s) have no .smdl equivalent and were dropped",
                    dataset.name,
                    dataset.unique_keys.len()
                ),
            )
            .with_model(model_scope)
            .with_dataset(&dataset.name),
        );
    }

    let mut skipped = HashSet::new();
    for field in &dataset.fields {
        match translate_field(field, dataset, model_scope, options, dialect, diagnostics) {
            Some(dimension) => entity.dimensions.push(dimension),
            None => {
                skipped.insert(field.name.clone());
                counts.skipped_field_count += 1;
            }
        }
    }
    restore_field_expressions(
        dataset,
        &skipped,
        &mut entity.dimensions,
        model_scope,
        dialect,
        diagnostics,
    );

    // Primary-key cascade: an entry referencing a skipped or unknown field
    // is dropped from the key; the .smdl primary key is optional.
    let imported: HashSet<&str> = entity.dimensions.iter().map(|d| d.name.as_str()).collect();
    for key_column in &dataset.primary_key {
        if imported.contains(key_column.as_str()) {
            entity.primary_key.push(key_column.clone());
        } else {
            diagnostics.push(
                Diagnostic::new(
                    Severity::Warning,
                    codes::PRIMARY_KEY_COLUMN_DROPPED,
                    format!(
                        "dataset '{}': primary key column '{}' does not correspond to an imported \
                         field and was dropped from the key",
                        dataset.name, key_column
                    ),
                )
                .with_model(model_scope)
                .with_dataset(&dataset.name)
                .with_item(key_column),
            );
        }
    }

    (entity, skipped)
}

fn translate_field(
    field: &Field,
    dataset: &Dataset,
    model_scope: Option<&str>,
    options: &ImportOptions,
    dialect: &dyn crate::sqlparser::dialect::Dialect,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<DimensionOut> {
    let scan = extensions::scan(&field.nonportable_extensions);
    report_extensions(&scan, model_scope, Some(&dataset.name), Some(&field.name), diagnostics);
    let coginiti = scan.coginiti.unwrap_or_default();

    if field.dimension.as_ref().is_some_and(|d| d.is_time.is_some()) {
        diagnostics.push(
            Diagnostic::new(
                Severity::Warning,
                codes::DROPPED_IS_TIME,
                format!(
                    "field '{}.{}': explicit is_time marker has no .smdl equivalent and was dropped",
                    dataset.name, field.name
                ),
            )
            .with_model(model_scope)
            .with_dataset(&dataset.name)
            .with_item(&field.name),
        );
    }

    let Some(expr) = select_expression(&field.expression, options) else {
        diagnostics.push(
            Diagnostic::new(
                Severity::Warning,
                codes::DIALECT_UNAVAILABLE,
                format!(
                    "field '{}.{}' has no `sql` key and no expression in the '{}' dialect or ANSI_SQL; the field was skipped",
                    dataset.name, field.name, options.platform
                ),
            )
            .with_model(model_scope)
            .with_dataset(&dataset.name)
            .with_item(&field.name),
        );
        return None;
    };

    // Nothing downstream parses a field's `expr`: the self-check covers
    // sources, types and relationship targets only. Not `dialect_unavailable`
    // either, the document does carry an expression for this platform.
    let mut skip = |reason: String| {
        diagnostics.push(
            Diagnostic::new(Severity::Warning, codes::FIELD_NOT_IMPORTABLE, reason)
                .with_model(model_scope)
                .with_dataset(&dataset.name)
                .with_item(&field.name),
        );
    };
    match parse_expression(expr, dialect) {
        Err(error) => {
            skip(format!(
                "field '{}.{}' does not parse as SQL in the '{}' dialect ({error}); the field was skipped",
                dataset.name, field.name, options.platform
            ));
            return None;
        }
        Ok(SqlAst::Expr::Function(function)) if aggregate_name(&function).is_some() => {
            skip(format!(
                "field '{}.{}' is an aggregate, and a field is a row-level expression; the field was skipped",
                dataset.name, field.name
            ));
            return None;
        }
        Ok(_) => {}
    }

    Some(DimensionOut {
        name: field.name.clone(),
        label: field.label.clone(),
        data_type: map_datatype(field.datatype).to_string(),
        expr: expr.to_string(),
        description: field.description.clone(),
        synonyms: take_synonyms(
            field.ai_context.as_ref(),
            model_scope,
            Some(&dataset.name),
            Some(&field.name),
            diagnostics,
        ),
        hidden: coginiti.hidden.unwrap_or(false),
    })
}

/// Give each imported field that stashes `field_expr` its authored
/// expression back, once every field of the dataset it names was imported.
/// An unusable stash is reported and the field keeps the document's
/// expression, which reads the same values over source columns.
fn restore_field_expressions(
    dataset: &Dataset,
    skipped: &HashSet<String>,
    dimensions: &mut [DimensionOut],
    model_scope: Option<&str>,
    dialect: &dyn crate::sqlparser::dialect::Dialect,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for field in &dataset.fields {
        let coginiti = extensions::scan(&field.nonportable_extensions).coginiti;
        let Some(field_expr) = coginiti.and_then(|c| c.field_expr) else {
            continue;
        };
        let Some(dimension) = dimensions.iter_mut().find(|d| d.name == field.name) else {
            continue;
        };
        match authored_field_check(&field_expr, dataset, skipped, dialect) {
            Ok(()) => dimension.expr = field_expr,
            Err(reason) => diagnostics.push(
                Diagnostic::new(
                    Severity::Warning,
                    codes::MALFORMED_COGINITI_EXTENSION,
                    format!(
                        "field '{}.{}': COGINITI extension field_expr was ignored: {reason}",
                        dataset.name, field.name
                    ),
                )
                .with_model(model_scope)
                .with_dataset(&dataset.name)
                .with_item(&field.name),
            ),
        }
    }
}

/// Why an authored field expression cannot be restored: it does not parse,
/// is an aggregate, or names (bare or qualified with the dataset) a field
/// skipped during import, which the name would then read as a column.
fn authored_field_check(
    field_expr: &str,
    dataset: &Dataset,
    skipped: &HashSet<String>,
    dialect: &dyn crate::sqlparser::dialect::Dialect,
) -> Result<(), String> {
    use crate::sqlparser::ast::visit_expressions;
    let expr = parse_expression(field_expr, dialect).map_err(|error| format!("it does not parse: {error}"))?;
    if matches!(&expr, SqlAst::Expr::Function(function) if aggregate_name(function).is_some()) {
        return Err("it is an aggregate".to_string());
    }
    let outcome = visit_expressions(&expr, |node: &SqlAst::Expr| {
        let name = match node {
            SqlAst::Expr::Identifier(ident) => &ident.value,
            SqlAst::Expr::CompoundIdentifier(parts) if parts.len() == 2 && parts[0].value == dataset.name => {
                &parts[1].value
            }
            _ => return ControlFlow::Continue(()),
        };
        match skipped.contains(name) {
            true => ControlFlow::Break(format!("it names field '{name}', which was skipped during import")),
            false => ControlFlow::Continue(()),
        }
    });
    match outcome {
        ControlFlow::Break(reason) => Err(reason),
        ControlFlow::Continue(()) => Ok(()),
    }
}

fn translate_relationship(
    relationship: &Relationship,
    datasets: &[Dataset],
    model_scope: Option<&str>,
    dialect: &dyn crate::sqlparser::dialect::Dialect,
    entities: &mut IndexMap<String, EntityOut>,
    skipped_fields: &HashMap<String, HashSet<String>>,
    unkeyed: &mut IndexMap<String, Vec<String>>,
    counts: &mut ImportCounts,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let scan = extensions::scan(&relationship.nonportable_extensions);
    report_extensions(&scan, model_scope, None, Some(&relationship.name), diagnostics);
    let coginiti = scan.coginiti.unwrap_or_default();

    fn exclude(
        relationship_name: &str,
        model_scope: Option<&str>,
        message: String,
        counts: &mut ImportCounts,
        diagnostics: &mut Vec<Diagnostic>,
    ) {
        counts.skipped_relationship_count += 1;
        diagnostics.push(
            Diagnostic::new(Severity::Warning, codes::RELATIONSHIP_EXCLUDED, message)
                .with_model(model_scope)
                .with_item(relationship_name),
        );
    }
    macro_rules! exclude {
        ($message:expr) => {
            exclude(&relationship.name, model_scope, $message, counts, diagnostics)
        };
    }

    if relationship.from_columns.len() != relationship.to_columns.len() {
        exclude!(format!(
            "relationship '{}': from_columns and to_columns have different lengths",
            relationship.name
        ));
        return;
    }
    for (dataset_name, columns) in [
        (&relationship.from, &relationship.from_columns),
        (&relationship.to, &relationship.to_columns),
    ] {
        let Some(entity) = entities.get(dataset_name.as_str()) else {
            exclude!(format!(
                "relationship '{}': dataset '{}' does not exist in this semantic model",
                relationship.name, dataset_name
            ));
            return;
        };
        let imported: HashSet<&str> = entity.dimensions.iter().map(|d| d.name.as_str()).collect();
        for column in columns {
            if !imported.contains(column.as_str()) {
                let cause = if skipped_fields
                    .get(dataset_name.as_str())
                    .is_some_and(|skipped| skipped.contains(column.as_str()))
                {
                    "was skipped during import"
                } else {
                    "does not exist"
                };
                exclude!(format!(
                    "relationship '{}': column '{}.{}' {}",
                    relationship.name, dataset_name, column, cause
                ));
                return;
            }
        }
    }

    // The Ossie `cardinality` decides the host: the many side of a
    // many-to-one, `from` for one-to-one.
    let (cardinality_host, cardinality_join_type) = match relationship.cardinality {
        None | Some(Cardinality::ManyToOne) => {
            (relationship.from.as_str(), crate::metadata::types::JoinType::ManyToOne)
        }
        Some(Cardinality::OneToMany) => (relationship.to.as_str(), crate::metadata::types::JoinType::ManyToOne),
        Some(Cardinality::OneToOne) => (relationship.from.as_str(), crate::metadata::types::JoinType::OneToOne),
    };
    // A recorded original join type restores an inversion performed on
    // export, where `from` is always the many side: a one_to_many block lives
    // on the one side (the Ossie `to` dataset), everything else on `from`.
    // `parse_join_type` accepts `one-to-many` and `ONE_TO_MANY` alike, so the
    // stored spelling cannot decide the host. Keep the parsed value.
    let recorded = match coginiti.join_type.as_deref() {
        None => None,
        Some(stored) => match crate::metadata::smdl::parse_join_type(stored) {
            Ok(parsed) => Some(parsed),
            Err(_) => {
                diagnostics.push(
                    Diagnostic::new(
                        Severity::Warning,
                        codes::MALFORMED_COGINITI_EXTENSION,
                        format!(
                            "relationship '{}': COGINITI extension join_type '{}' is not a known \
                             join type and was ignored",
                            relationship.name, stored
                        ),
                    )
                    .with_model(model_scope)
                    .with_item(&relationship.name),
                );
                None
            }
        },
    };
    let (host_name, join_type) = match recorded {
        // The one side hosts a one-to-many; everything else hosts on `from`.
        Some(recorded @ crate::metadata::types::JoinType::OneToMany) => (relationship.to.as_str(), recorded),
        Some(recorded) => (relationship.from.as_str(), recorded),
        None => (cardinality_host, cardinality_join_type),
    };
    let join_type = canonical_join_type(join_type);

    let name = restored_name(
        coginiti.original_name.as_deref(),
        &relationship.name,
        "relationship",
        model_scope,
        diagnostics,
    );
    let host = entities.get(host_name).expect("host existence checked above");
    if host.relationships.iter().any(|r| r.name == name) {
        exclude!(format!(
            "relationship '{}': entity '{}' already has a relationship named '{}'",
            relationship.name, host_name, name
        ));
        return;
    }

    // The side each row of the other side matches at most once must be keyed.
    let (one_side, one_side_columns) = match relationship.cardinality {
        Some(Cardinality::OneToMany) => (&relationship.from, &relationship.from_columns),
        _ => (&relationship.to, &relationship.to_columns),
    };
    if let Some(to_dataset) = datasets.iter().find(|dataset| &dataset.name == one_side) {
        let mut declared_keys: Vec<&[String]> = Vec::new();
        if !to_dataset.primary_key.is_empty() {
            declared_keys.push(&to_dataset.primary_key);
        }
        declared_keys.extend(
            to_dataset
                .unique_keys
                .iter()
                .filter(|key| !key.is_empty())
                .map(Vec::as_slice),
        );
        let to_columns: HashSet<&str> = one_side_columns.iter().map(String::as_str).collect();
        let covered = declared_keys
            .iter()
            .any(|key| key.iter().all(|column| to_columns.contains(column.as_str())));
        if declared_keys.is_empty() {
            unkeyed
                .entry(one_side.clone())
                .or_default()
                .push(relationship.name.clone());
        } else if !covered {
            diagnostics.push(
                Diagnostic::new(
                    Severity::Warning,
                    codes::RELATIONSHIP_TARGET_NOT_KEY,
                    format!(
                        "relationship '{}': the join columns do not cover a key declared by dataset '{}'",
                        relationship.name, one_side
                    ),
                )
                .with_model(model_scope)
                .with_dataset(one_side)
                .with_item(&relationship.name),
            );
        }
    }

    // A COGINITI join_expr carries the full original smdl predicate whose
    // equality core the column arrays hold; restore it verbatim when it
    // still validates against the imported entities, otherwise fall back
    // to the equality join so a stale extension can never break the layer.
    let expr = match coginiti.join_expr.as_deref() {
        Some(stored) => match validate_join_expr(stored, relationship, host_name, entities, skipped_fields, dialect) {
            Ok(()) => stored.to_string(),
            Err(cause) => {
                diagnostics.push(
                    Diagnostic::new(
                        Severity::Warning,
                        codes::MALFORMED_COGINITI_EXTENSION,
                        format!(
                            "relationship '{}': COGINITI extension join_expr was ignored ({}); \
                             the column-array equality join was used instead",
                            relationship.name, cause
                        ),
                    )
                    .with_model(model_scope)
                    .with_item(&relationship.name),
                );
                equality_expr(relationship)
            }
        },
        None => equality_expr(relationship),
    };

    entities
        .get_mut(host_name)
        .expect("host existence checked above")
        .relationships
        .push(RelationshipOut {
            name,
            label: coginiti.label.clone(),
            join_type,
            expr,
        });
}

/// The join expression synthesized from the relationship's column arrays.
fn equality_expr(relationship: &Relationship) -> String {
    relationship
        .from_columns
        .iter()
        .zip(&relationship.to_columns)
        .map(|(from_column, to_column)| {
            format!(
                "{}.{} = {}.{}",
                relationship.from, from_column, relationship.to, to_column
            )
        })
        .collect::<Vec<_>>()
        .join(" AND ")
}

/// A stored join_expr is restored only when it parses and every column
/// reference is `entity.column` over the relationship's two endpoints,
/// naming an imported dimension.
fn validate_join_expr(
    stored: &str,
    relationship: &Relationship,
    host_name: &str,
    entities: &IndexMap<String, EntityOut>,
    skipped_fields: &HashMap<String, HashSet<String>>,
    dialect: &dyn crate::sqlparser::dialect::Dialect,
) -> Result<(), String> {
    use crate::sqlparser::ast::visit_expressions;
    let expr = parse_expression(stored, dialect).map_err(|error| format!("it does not parse: {error}"))?;
    let outcome = visit_expressions(&expr, |node: &SqlAst::Expr| {
        match node {
            SqlAst::Expr::Identifier(ident) => {
                return ControlFlow::Break(format!(
                    "column reference '{}' is not qualified with an entity name",
                    ident.value
                ));
            }
            SqlAst::Expr::CompoundIdentifier(parts) => {
                let reference = || parts.iter().map(|p| p.value.as_str()).collect::<Vec<_>>().join(".");
                if parts.len() != 2 || (parts[0].value != relationship.from && parts[0].value != relationship.to) {
                    return ControlFlow::Break(format!(
                        "'{}' does not reference the relationship's entities '{}' and '{}'",
                        reference(),
                        relationship.from,
                        relationship.to
                    ));
                }
                let (entity, column) = (&parts[0].value, &parts[1].value);
                let imported = entities
                    .get(entity.as_str())
                    .is_some_and(|e| e.dimensions.iter().any(|d| &d.name == column));
                if !imported {
                    let cause = if skipped_fields
                        .get(entity.as_str())
                        .is_some_and(|skipped| skipped.contains(column.as_str()))
                    {
                        "was skipped during import"
                    } else {
                        "does not exist"
                    };
                    return ControlFlow::Break(format!("column '{}' {}", reference(), cause));
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    });
    if let ControlFlow::Break(cause) = outcome {
        return Err(cause);
    }
    // The loader resolves the target by splitting on `=` and `.` rather than
    // parsing, so a predicate whose first conjunct carries its own equality
    // reads as garbage and would fail the whole import.
    match crate::metadata::smdl::extract_target_entity(stored, host_name) {
        Ok(target) if target == relationship.from || target == relationship.to => Ok(()),
        Ok(target) => Err(format!(
            "the smdl loader would read its join target as '{target}', not '{}' or '{}'",
            relationship.from, relationship.to
        )),
        Err(cause) => Err(format!("the smdl loader cannot read its join target: {cause}")),
    }
}

/// Per-model lookups for metric translation, built once. All are invariant
/// across a model's metrics: translating one adds measures, never datasets,
/// fields or relationships.
struct ModelIndex<'a> {
    dialect: &'a dyn crate::sqlparser::dialect::Dialect,
    dataset_names: HashSet<String>,
    /// Bare column references anchor to the only dataset of a single-dataset
    /// model, several ecosystems writing measures bare by convention.
    single_dataset: Option<String>,
    /// Dimension name to the datasets declaring it, for the same anchoring.
    field_owners: HashMap<String, Vec<String>>,
    /// Datasets joined by a relationship, directly or through one.
    relationship_adjacency: HashMap<String, HashSet<String>>,
}

impl<'a> ModelIndex<'a> {
    fn build(entities: &IndexMap<String, EntityOut>, dialect: &'a dyn crate::sqlparser::dialect::Dialect) -> Self {
        let mut field_owners: HashMap<String, Vec<String>> = HashMap::new();
        for (entity_name, entity) in entities.iter() {
            for dimension in &entity.dimensions {
                field_owners
                    .entry(dimension.name.clone())
                    .or_default()
                    .push(entity_name.clone());
            }
        }
        ModelIndex {
            dialect,
            dataset_names: entities.keys().cloned().collect(),
            single_dataset: (entities.len() == 1).then(|| entities.keys().next().expect("non-empty").clone()),
            field_owners,
            relationship_adjacency: relationship_adjacency(entities, dialect),
        }
    }
}

/// Import one metric: model-scoped, or dataset-scoped when `scope` names the
/// dataset that declares it.
#[allow(clippy::too_many_arguments)]
fn translate_metric(
    metric: &Metric,
    scope: Option<&Dataset>,
    model_scope: Option<&str>,
    options: &ImportOptions,
    index: &ModelIndex<'_>,
    entities: &mut IndexMap<String, EntityOut>,
    counts: &mut ImportCounts,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let dialect = index.dialect;
    let scan = extensions::scan(&metric.nonportable_extensions);
    report_extensions(&scan, model_scope, None, Some(&metric.name), diagnostics);
    let mut coginiti = scan.coginiti.unwrap_or_default();

    fn skip(
        metric_name: &str,
        model_scope: Option<&str>,
        code: &'static str,
        message: String,
        counts: &mut ImportCounts,
        diagnostics: &mut Vec<Diagnostic>,
    ) {
        counts.skipped_metric_count += 1;
        diagnostics.push(
            Diagnostic::new(Severity::Warning, code, message)
                .with_model(model_scope)
                .with_item(metric_name),
        );
    }
    macro_rules! skip {
        ($code:expr, $message:expr) => {
            skip(&metric.name, model_scope, $code, $message, counts, diagnostics)
        };
    }

    let Some(expr) = select_expression(&metric.expression, options) else {
        skip!(
            codes::DIALECT_UNAVAILABLE,
            format!(
                "metric '{}' has no `sql` key and no expression in the '{}' dialect or ANSI_SQL; the metric was skipped",
                metric.name, options.platform
            )
        );
        return;
    };

    if let Some(dataset) = scope {
        if let Some(entity) = coginiti.entity.as_deref().filter(|entity| *entity != dataset.name) {
            diagnostics.push(
                Diagnostic::new(
                    Severity::Warning,
                    codes::MALFORMED_COGINITI_EXTENSION,
                    format!(
                        "metric '{}': COGINITI extension entity '{entity}' is not the dataset that \
                             declares the metric and was ignored",
                        metric.name
                    ),
                )
                .with_model(model_scope)
                .with_item(&metric.name),
            );
        }
        coginiti.entity = Some(dataset.name.clone());
    }

    // A cumulative definition stashed by our exporter restores the measure;
    // its metric SQL is a window, which the aggregate path below skips. Ahead
    // of the qualification, so a window the platform's dialect does not parse
    // still restores.
    if let Some(cumulative) = coginiti.cumulative.as_ref() {
        match restore_cumulative_measure(
            metric,
            cumulative,
            &coginiti,
            model_scope,
            entities,
            counts,
            diagnostics,
        ) {
            Ok(()) => return,
            Err(reason) => diagnostics.push(
                Diagnostic::new(
                    Severity::Warning,
                    codes::MALFORMED_COGINITI_EXTENSION,
                    format!(
                        "metric '{}': COGINITI extension cumulative was ignored: {reason}",
                        metric.name
                    ),
                )
                .with_model(model_scope)
                .with_item(&metric.name),
            ),
        }
    }

    // A dataset-scoped metric is a model-scoped one anchored on its dataset,
    // its expression qualified with the dataset name.
    let qualified;
    let expr = match scope {
        None => expr,
        Some(dataset) => {
            let entity = entities.get(&dataset.name).expect("every dataset became an entity");
            match qualify_dataset_expression(expr, dataset, entity, dialect) {
                Ok(sql) => {
                    qualified = sql;
                    qualified.as_str()
                }
                Err(reason) => {
                    skip!(
                        codes::METRIC_NOT_IMPORTABLE,
                        format!("metric '{}' was skipped: {}", metric.name, reason)
                    );
                    return;
                }
            }
        }
    };

    // A derived formula stashed by our exporter restores the derived measure
    // itself; its expansion, the metric's SQL, is a ratio or arithmetic the
    // aggregate path below would only skip. An unusable stash is reported
    // and the metric takes that path, as the design promises for every
    // COGINITI key.
    if let Some(derived_expr) = coginiti.derived_expr.as_deref() {
        match restore_derived_measure(
            metric,
            derived_expr,
            &coginiti,
            model_scope,
            dialect,
            entities,
            counts,
            diagnostics,
        ) {
            Ok(()) => return,
            Err(reason) => diagnostics.push(
                Diagnostic::new(
                    Severity::Warning,
                    codes::MALFORMED_COGINITI_EXTENSION,
                    format!(
                        "metric '{}': COGINITI extension derived_expr was ignored: {reason}",
                        metric.name
                    ),
                )
                .with_model(model_scope)
                .with_item(&metric.name),
            ),
        }
    }

    // The stem must dodge the leaf names, built from whichever name the
    // measure ends up with, and the dataset qualifying a foreign leaf.
    let leaf_name_source = format!(
        "{} {} {}",
        metric.name,
        coginiti.original_name.as_deref().unwrap_or_default(),
        index.dataset_names.iter().cloned().collect::<Vec<_>>().join(" ")
    );
    // Our exporter names the owning entity: metric SQL does not always
    // (`COUNT(1)`, or a measure reaching a related entity).
    let anchor = match coginiti.entity.as_deref() {
        Some(entity) if index.dataset_names.contains(entity) => Some(Anchor {
            dataset: entity,
            adjacency: &index.relationship_adjacency,
        }),
        Some(entity) => {
            diagnostics.push(
                Diagnostic::new(
                    Severity::Warning,
                    codes::MALFORMED_COGINITI_EXTENSION,
                    format!(
                        "metric '{}': COGINITI extension entity '{entity}' is not a dataset of this semantic \
                         model and was ignored",
                        metric.name
                    ),
                )
                .with_model(model_scope)
                .with_item(&metric.name),
            );
            None
        }
        None => None,
    };
    let parsed = match parse_metric(
        expr,
        &leaf_name_source,
        &index.dataset_names,
        &index.field_owners,
        index.single_dataset.as_deref(),
        anchor,
        dialect,
    ) {
        Ok(MetricShape::Single(parsed)) => parsed,
        Ok(MetricShape::Composite(composite)) => {
            return import_composite_metric(
                metric,
                composite,
                &coginiti,
                model_scope,
                index,
                entities,
                counts,
                diagnostics,
            );
        }
        Err(reason) => {
            skip!(
                codes::METRIC_NOT_IMPORTABLE,
                format!("metric '{}' was skipped: {}", metric.name, reason)
            );
            return;
        }
    };

    let name = restored_name(
        coginiti.original_name.as_deref(),
        &metric.name,
        "metric",
        model_scope,
        diagnostics,
    );
    let synonyms = take_synonyms(
        metric.ai_context.as_ref(),
        model_scope,
        None,
        Some(&metric.name),
        diagnostics,
    );
    let entity = entities
        .get_mut(parsed.dataset.as_str())
        .expect("anchor dataset validated by the parser");
    if entity.dimensions.iter().any(|d| d.name == name) || entity.measures.iter().any(|m| m.name == name) {
        skip!(
            codes::METRIC_NAME_COLLISION,
            format!(
                "metric '{}' was skipped: entity '{}' already has a field named '{}'",
                metric.name, parsed.dataset, name
            )
        );
        return;
    }

    // A filter stashed together with measure_expr means the metric's
    // expression is the CASE-folded aggregate: restore the clean shape.
    // A filter alone (hand-authored) applies to the metric's own
    // expression — the original v1 meaning. An unusable stash degrades
    // to the folded expression, which is numerically correct.
    let (expr, filter) = match (&coginiti.filter, &coginiti.measure_expr) {
        (Some(filter_sql), Some(measure_expr))
            if entity_local(measure_expr, &parsed.dataset, dialect)
                && filter_resolves(filter_sql, &parsed.dataset, &index.dataset_names, dialect) =>
        {
            (measure_expr.clone(), Some(filter_sql.clone()))
        }
        (Some(_), Some(_)) => {
            diagnostics.push(
                Diagnostic::new(
                    Severity::Warning,
                    codes::MALFORMED_COGINITI_EXTENSION,
                    format!(
                        "metric '{}': COGINITI extension filter/measure_expr are not valid for \
                         entity '{}' and were ignored; the folded expression was imported",
                        metric.name, parsed.dataset
                    ),
                )
                .with_model(model_scope)
                .with_item(&metric.name),
            );
            (parsed.inner_expr.clone(), None)
        }
        (Some(filter_sql), None) if entity_local(filter_sql, &parsed.dataset, dialect) => {
            (parsed.inner_expr.clone(), Some(filter_sql.clone()))
        }
        (Some(_), None) => {
            diagnostics.push(
                Diagnostic::new(
                    Severity::Warning,
                    codes::MALFORMED_COGINITI_EXTENSION,
                    format!(
                        "metric '{}': COGINITI extension filter is not valid for entity '{}' and \
                         was ignored",
                        metric.name, parsed.dataset
                    ),
                )
                .with_model(model_scope)
                .with_item(&metric.name),
            );
            (parsed.inner_expr.clone(), None)
        }
        (None, None) => (parsed.inner_expr.clone(), None),
        (None, Some(_)) => {
            diagnostics.push(
                Diagnostic::new(
                    Severity::Warning,
                    codes::MALFORMED_COGINITI_EXTENSION,
                    format!(
                        "metric '{}': COGINITI extension measure_expr without filter was ignored",
                        metric.name
                    ),
                )
                .with_model(model_scope)
                .with_item(&metric.name),
            );
            (parsed.inner_expr.clone(), None)
        }
    };

    // A FILTER (WHERE ...) clause on the metric's own SQL narrows the rows
    // on top of whatever the stash restored; both are row predicates on the
    // same entity, so their conjunction is exact.
    let filter = match (filter, &parsed.filter) {
        (Some(stashed), Some(sql)) => Some(format!("({stashed}) AND ({sql})")),
        (None, Some(sql)) => Some(sql.clone()),
        (stashed, None) => stashed,
    };

    // An unusable block degrades to the plain aggregate the metric SQL says.
    let non_additive = match coginiti
        .non_additive
        .as_ref()
        .map(|block| restore_non_additive(block, entity))
    {
        None => None,
        Some(Ok(block)) => Some(block),
        Some(Err(reason)) => {
            diagnostics.push(
                Diagnostic::new(
                    Severity::Warning,
                    codes::MALFORMED_COGINITI_EXTENSION,
                    format!(
                        "metric '{}': COGINITI extension non_additive was ignored: {reason}; the plain aggregate \
                         was imported",
                        metric.name
                    ),
                )
                .with_model(model_scope)
                .with_item(&metric.name),
            );
            None
        }
    };

    entity.measures.push(MeasureOut {
        name,
        label: coginiti.label.clone(),
        data_type: map_datatype(metric.datatype).to_string(),
        expr,
        aggregation_type: Some(parsed.aggregation_type.to_string()),
        filter,
        non_additive,
        description: metric.description.clone(),
        synonyms,
        hidden: coginiti.hidden.unwrap_or(false),
        ..Default::default()
    });
}

/// The `source` qualifier of a dataset-scoped metric: an unquoted one in any
/// case, as field names resolve; quoted, only as written.
fn is_source_qualifier(qualifier: &SqlAst::Ident) -> bool {
    match qualifier.quote_style {
        Some(_) => qualifier.value == "source",
        None => qualifier.value.eq_ignore_ascii_case("source"),
    }
}

/// Rewrite a dataset-scoped metric expression into the model-scoped form:
/// a bare field `x` and a source column `source.x` both become `dataset.x`,
/// and `COUNT(*)` becomes `COUNT(dataset.*)`. Field names resolve without
/// regard to case, as in the spec. In an aggregated measure smdl resolves a
/// bare name to the entity's dimension first and to the physical column
/// otherwise (measures are not looked up there), so a source column stays
/// reachable only while no dimension of another meaning shadows it.
fn qualify_dataset_expression(
    expr_sql: &str,
    dataset: &Dataset,
    entity: &EntityOut,
    dialect: &dyn crate::sqlparser::dialect::Dialect,
) -> Result<String, String> {
    use crate::sqlparser::ast::visit_expressions_mut;
    let mut expr =
        parse_expression(expr_sql, dialect).map_err(|error| format!("expression does not parse: {error}"))?;
    let dataset_ident = SqlAst::Ident::new(dataset.name.clone());
    let qualified =
        |column: &SqlAst::Ident| SqlAst::Expr::CompoundIdentifier(vec![dataset_ident.clone(), column.clone()]);
    // a quoted name matches its case exactly
    let dimension = |field: &SqlAst::Ident| {
        let dimensions = || entity.dimensions.iter();
        dimensions()
            .find(|dimension| dimension.name == field.value)
            .or_else(|| {
                field
                    .quote_style
                    .is_none()
                    .then(|| dimensions().find(|dimension| dimension.name.eq_ignore_ascii_case(&field.value)))
                    .flatten()
            })
    };
    let outcome = visit_expressions_mut(&mut expr, |node: &mut SqlAst::Expr| {
        match node {
            SqlAst::Expr::Identifier(field) => {
                let Some(dimension) = dimension(field) else {
                    let named = |f: &Field| match field.quote_style {
                        Some(_) => f.name == field.value,
                        None => f.name.eq_ignore_ascii_case(&field.value),
                    };
                    let cause = match dataset.fields.iter().any(named) {
                        true => "was skipped during import",
                        false => "is not a field of the dataset",
                    };
                    return ControlFlow::Break(format!("'{}' {cause}", field.value));
                };
                *node = qualified(&SqlAst::Ident::new(dimension.name.clone()));
            }
            SqlAst::Expr::CompoundIdentifier(parts) if parts.len() == 2 && is_source_qualifier(&parts[0]) => {
                let column = &parts[1];
                let shadow = entity.dimensions.iter().find(|d| d.name == column.value);
                let same_column = |expr: &str| expr == column.value || expr == column.to_string();
                if let Some(shadow) = shadow.filter(|d| !same_column(d.expr.trim())) {
                    return ControlFlow::Break(format!(
                        "source column '{}' is shadowed by the field of the same name ('{}'), and smdl \
                         resolves the bare name to the field",
                        column.value, shadow.expr
                    ));
                }
                *node = qualified(column);
            }
            SqlAst::Expr::CompoundIdentifier(parts) => {
                return ControlFlow::Break(format!(
                    "'{}' is outside the dataset; a dataset-scoped metric references its own fields and \
                     `source.column` only",
                    parts.iter().map(|p| p.value.as_str()).collect::<Vec<_>>().join(".")
                ));
            }
            SqlAst::Expr::Function(function) => {
                if function.name.to_string().eq_ignore_ascii_case("AGG") {
                    return ControlFlow::Break(
                        "AGG() evaluates a measure of the source, which has no smdl form".to_string(),
                    );
                }
                if let SqlAst::FunctionArguments::List(list) = &mut function.args {
                    for argument in &mut list.args {
                        if let SqlAst::FunctionArg::Unnamed(SqlAst::FunctionArgExpr::Wildcard) = argument {
                            *argument = SqlAst::FunctionArg::Unnamed(SqlAst::FunctionArgExpr::QualifiedWildcard(
                                SqlAst::ObjectName::from(vec![dataset_ident.clone()]),
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    });
    match outcome {
        ControlFlow::Break(reason) => Err(reason),
        ControlFlow::Continue(()) => Ok(expr.to_string()),
    }
}

/// Import a composite metric as hidden leaf measures plus a derived measure.
/// The derived measure lives on the anchor: the first dataset in the formula
/// that is not a query source, since the engine does not join out of a
/// query-based entity. Every other dataset must be reachable from the anchor
/// over the imported relationships, or the engine would refuse the query.
#[allow(clippy::too_many_arguments)]
fn import_composite_metric(
    metric: &Metric,
    composite: CompositeMetric,
    coginiti: &extensions::CoginitiExtension,
    model_scope: Option<&str>,
    index: &ModelIndex<'_>,
    entities: &mut IndexMap<String, EntityOut>,
    counts: &mut ImportCounts,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let skip = |code: &'static str, message: String, counts: &mut ImportCounts, diagnostics: &mut Vec<Diagnostic>| {
        counts.skipped_metric_count += 1;
        diagnostics.push(
            Diagnostic::new(Severity::Warning, code, message)
                .with_model(model_scope)
                .with_item(&metric.name),
        );
    };

    let mut datasets: Vec<String> = Vec::new();
    for leaf in &composite.leaves {
        if !datasets.contains(&leaf.parsed.dataset) {
            datasets.push(leaf.parsed.dataset.clone());
        }
    }
    let anchor = if datasets.len() == 1 {
        datasets[0].clone()
    } else {
        match datasets.iter().find(|name| entities[name.as_str()].query.is_none()) {
            Some(anchor) => anchor.clone(),
            None => {
                skip(
                    codes::METRIC_NOT_IMPORTABLE,
                    format!(
                        "metric '{}' was skipped: it aggregates over {}, and every one of them is a query source; \
                         Coginiti cannot join out of a query-based entity",
                        metric.name,
                        quoted_list(&datasets)
                    ),
                    counts,
                    diagnostics,
                );
                return;
            }
        }
    };
    if datasets.len() > 1 {
        if let Some(unreachable) = datasets
            .iter()
            .find(|name| **name != anchor && !related(&index.relationship_adjacency, &anchor, name))
        {
            skip(
                codes::METRIC_NOT_IMPORTABLE,
                format!(
                    "metric '{}' was skipped: it aggregates over '{}' and '{}', and the semantic model has no \
                     relationship path between them",
                    metric.name, anchor, unreachable
                ),
                counts,
                diagnostics,
            );
            return;
        }
    }

    let name = restored_name(
        coginiti.original_name.as_deref(),
        &metric.name,
        "metric",
        model_scope,
        diagnostics,
    );
    if let Some(taken) = entities[anchor.as_str()]
        .dimensions
        .iter()
        .map(|d| d.name.as_str())
        .chain(entities[anchor.as_str()].measures.iter().map(|m| m.name.as_str()))
        .find(|existing| *existing == name)
    {
        skip(
            codes::METRIC_NAME_COLLISION,
            format!(
                "metric '{}' was skipped: entity '{}' already has a field named '{}'",
                metric.name, anchor, taken
            ),
            counts,
            diagnostics,
        );
        return;
    }
    if coginiti.filter.is_some() || coginiti.measure_expr.is_some() {
        diagnostics.push(
            Diagnostic::new(
                Severity::Warning,
                codes::MALFORMED_COGINITI_EXTENSION,
                format!(
                    "metric '{}': COGINITI extension filter/measure_expr do not apply to a metric with several \
                     aggregates and were ignored",
                    metric.name
                ),
            )
            .with_model(model_scope)
            .with_item(&metric.name),
        );
    }

    // Leaf names: `<metric>_<aggregate>`, suffixed past anything the entity
    // already declares, the metric's own name, and this metric's other leaves.
    let mut leaf_names: Vec<(String, String)> = Vec::new(); // (dataset, name)
    for leaf in &composite.leaves {
        let dataset = &leaf.parsed.dataset;
        let entity = &entities[dataset.as_str()];
        let taken = |candidate: &str| {
            entity.dimensions.iter().any(|d| d.name == candidate)
                || entity.measures.iter().any(|m| m.name == candidate)
                || (*dataset == anchor && candidate == name)
                || leaf_names
                    .iter()
                    .any(|(owner, leaf)| owner == dataset && leaf == candidate)
        };
        let base = format!("{name}_{}", leaf.parsed.aggregation_type);
        let mut candidate = base.clone();
        let mut suffix = 2;
        while taken(&candidate) {
            candidate = format!("{base}_{suffix}");
            suffix += 1;
        }
        leaf_names.push((dataset.clone(), candidate));
    }

    let mut formula = composite.formula.clone();
    for (leaf, (dataset, leaf_name)) in composite.leaves.iter().zip(&leaf_names) {
        let reference = if *dataset == anchor {
            leaf_name.clone()
        } else {
            format!("{dataset}.{leaf_name}")
        };
        formula = formula.replace(&leaf.placeholder, &reference);
    }

    let data_type = map_datatype(metric.datatype).to_string();
    for (leaf, (dataset, leaf_name)) in composite.leaves.iter().zip(&leaf_names) {
        let leaf_type = match leaf.parsed.aggregation_type {
            "count" | "count_distinct" => "integer".to_string(),
            _ => data_type.clone(),
        };
        entities
            .get_mut(dataset.as_str())
            .expect("leaf dataset validated by the parser")
            .measures
            .push(MeasureOut {
                name: leaf_name.clone(),
                label: None,
                data_type: leaf_type,
                expr: leaf.parsed.inner_expr.clone(),
                aggregation_type: Some(leaf.parsed.aggregation_type.to_string()),
                filter: leaf.parsed.filter.clone(),
                description: None,
                synonyms: Vec::new(),
                hidden: true,
                ..Default::default()
            });
    }
    let synonyms = take_synonyms(
        metric.ai_context.as_ref(),
        model_scope,
        None,
        Some(&metric.name),
        diagnostics,
    );
    entities
        .get_mut(anchor.as_str())
        .expect("anchor is a leaf dataset")
        .measures
        .push(MeasureOut {
            name,
            label: coginiti.label.clone(),
            data_type,
            expr: formula,
            aggregation_type: None,
            filter: None,
            description: metric.description.clone(),
            synonyms,
            hidden: coginiti.hidden.unwrap_or(false),
            ..Default::default()
        });
    diagnostics.push(
        Diagnostic::new(
            Severity::Info,
            codes::METRIC_DECOMPOSED,
            format!(
                "metric '{}' was imported as a derived measure on '{}' over {} hidden measure{}: {}",
                metric.name,
                anchor,
                leaf_names.len(),
                if leaf_names.len() == 1 { "" } else { "s" },
                leaf_names
                    .iter()
                    .map(|(dataset, leaf)| format!("{dataset}.{leaf}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
        .with_model(model_scope)
        .with_item(&metric.name),
    );
}

fn quoted_list(names: &[String]) -> String {
    names
        .iter()
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Undirected entity adjacency over the relationships imported so far. Each
/// relationship's expression is `a.x = b.y [AND ...]`, or a restored
/// join_expr over the same two entities; the entities it names are joined.
fn relationship_adjacency(
    entities: &IndexMap<String, EntityOut>,
    dialect: &dyn crate::sqlparser::dialect::Dialect,
) -> HashMap<String, HashSet<String>> {
    use crate::sqlparser::ast::visit_expressions;
    let mut adjacency: HashMap<String, HashSet<String>> = HashMap::new();
    for (host, entity) in entities {
        for relationship in &entity.relationships {
            let Ok(expr) = parse_expression(&relationship.expr, dialect) else {
                continue;
            };
            let mut named: HashSet<String> = [host.clone()].into();
            let _ = visit_expressions(&expr, |node: &SqlAst::Expr| {
                if let SqlAst::Expr::CompoundIdentifier(parts) = node {
                    if parts.len() == 2 && entities.contains_key(&parts[0].value) {
                        named.insert(parts[0].value.clone());
                    }
                }
                ControlFlow::<()>::Continue(())
            });
            for a in &named {
                for b in &named {
                    if a != b {
                        adjacency.entry(a.clone()).or_default().insert(b.clone());
                    }
                }
            }
        }
    }
    adjacency
}

/// Whether `to` is reachable from `from` over the adjacency.
fn related(adjacency: &HashMap<String, HashSet<String>>, from: &str, to: &str) -> bool {
    let mut seen: HashSet<&str> = [from].into();
    let mut queue: std::collections::VecDeque<&str> = [from].into();
    while let Some(current) = queue.pop_front() {
        if current == to {
            return true;
        }
        if let Some(next) = adjacency.get(current) {
            for neighbour in next {
                if seen.insert(neighbour.as_str()) {
                    queue.push_back(neighbour.as_str());
                }
            }
        }
    }
    false
}

/// Restore a derived measure from the `derived_expr` / `entity` keys of the
/// COGINITI extension. `Err` means the stash is unusable and says why; the
/// caller then treats the metric as any other. The loader accepts unknown
/// bare identifiers as physical columns, so only what would break the
/// generated file is checked here: the anchor, the syntax, and the datasets
/// that qualified references name.
#[allow(clippy::too_many_arguments)]
fn restore_derived_measure(
    metric: &Metric,
    derived_expr: &str,
    coginiti: &extensions::CoginitiExtension,
    model_scope: Option<&str>,
    dialect: &dyn crate::sqlparser::dialect::Dialect,
    entities: &mut IndexMap<String, EntityOut>,
    counts: &mut ImportCounts,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), String> {
    use crate::sqlparser::ast::visit_expressions;

    let anchor = coginiti.entity.as_deref().ok_or("no entity is named")?;
    if !entities.contains_key(anchor) {
        return Err(format!("entity '{anchor}' is not a dataset of this semantic model"));
    }
    let expr =
        parse_expression(derived_expr, dialect).map_err(|error| format!("derived_expr does not parse: {error}"))?;
    let mut unknown_dataset = None;
    let _ = visit_expressions(&expr, |node: &SqlAst::Expr| {
        if let SqlAst::Expr::CompoundIdentifier(parts) = node {
            if parts.len() == 2 && !entities.contains_key(&parts[0].value) {
                unknown_dataset = Some(parts[0].value.clone());
                return ControlFlow::Break(());
            }
        }
        ControlFlow::<()>::Continue(())
    });
    if let Some(dataset) = unknown_dataset {
        return Err(format!(
            "derived_expr references dataset '{dataset}', which is not in this semantic model"
        ));
    }

    let shape = MeasureOut {
        expr: derived_expr.to_string(),
        ..Default::default()
    };
    push_restored_measure(
        metric,
        coginiti,
        anchor,
        shape,
        model_scope,
        entities,
        counts,
        diagnostics,
    );
    Ok(())
}

/// Restore a cumulative measure from the `cumulative` / `entity` keys of the
/// COGINITI extension. `Err` means the stash is unusable and says why; the
/// caller then treats the metric as any other. The loader refuses a cumulative
/// measure without a sum or count base, over a non-additive base or without a
/// date time dimension, so the restore checks them in the entity as imported.
/// The metrics carrying this key are translated last, after any base declared
/// later in the document.
#[allow(clippy::too_many_arguments)]
fn restore_cumulative_measure(
    metric: &Metric,
    cumulative: &extensions::CumulativeRef,
    coginiti: &extensions::CoginitiExtension,
    model_scope: Option<&str>,
    entities: &mut IndexMap<String, EntityOut>,
    counts: &mut ImportCounts,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), String> {
    let anchor = coginiti.entity.as_deref().ok_or("no entity is named")?;
    let entity = entities
        .get(anchor)
        .ok_or_else(|| format!("entity '{anchor}' is not a dataset of this semantic model"))?;
    let base = entity.measures.iter().find(|measure| measure.name == cumulative.base);
    match base {
        None => {
            return Err(format!(
                "base measure '{}' is not a measure of entity '{anchor}'",
                cumulative.base
            ))
        }
        Some(base) if base.non_additive.is_some() => {
            return Err(format!("base measure '{}' is non-additive", cumulative.base))
        }
        Some(base) if matches!(base.aggregation_type.as_deref(), Some("sum" | "count")) => {}
        Some(_) => return Err(format!("base measure '{}' does not use sum or count", cumulative.base)),
    }
    let time = entity
        .dimensions
        .iter()
        .find(|dimension| dimension.name == cumulative.time_dimension);
    match time.map(|dimension| dimension.data_type.as_str()) {
        None => {
            return Err(format!(
                "time dimension '{}' is not a dimension of entity '{anchor}'",
                cumulative.time_dimension
            ))
        }
        Some("date" | "datetime") => {}
        Some(_) => {
            return Err(format!(
                "time dimension '{}' is not a date or datetime",
                cumulative.time_dimension
            ))
        }
    }
    match (&cumulative.window, &cumulative.grain_to_date) {
        (Some(window), None) => {
            crate::metadata::layer_loader::parse_cumulative_window(window)?;
        }
        (None, Some(grain)) => {
            grain.parse::<crate::metadata::CumulativeGrain>()?;
        }
        _ => return Err("exactly one of window and grain_to_date must be set".into()),
    }

    let shape = MeasureOut {
        expr: cumulative.base.clone(),
        window: cumulative.window.clone(),
        grain_to_date: cumulative.grain_to_date.clone(),
        time_dimension: Some(cumulative.time_dimension.clone()),
        ..Default::default()
    };
    push_restored_measure(
        metric,
        coginiti,
        anchor,
        shape,
        model_scope,
        entities,
        counts,
        diagnostics,
    );
    Ok(())
}

/// The `non_additive` block of the COGINITI extension, checked against the
/// entity as imported: the loader would refuse the whole import over a bad
/// block. `Err` says why the block is unusable.
fn restore_non_additive(block: &extensions::NonAdditiveRef, entity: &EntityOut) -> Result<NonAdditiveOut, String> {
    let find = |name: &str| entity.dimensions.iter().find(|dimension| dimension.name == name);
    match find(&block.dimension).map(|dimension| dimension.data_type.as_str()) {
        None => {
            return Err(format!(
                "dimension '{}' is not a dimension of entity '{}'",
                block.dimension, entity.name
            ))
        }
        Some("date" | "datetime") => {}
        Some(_) => return Err(format!("dimension '{}' is not a date or datetime", block.dimension)),
    }
    let window_choice = block.window_choice.parse::<crate::metadata::WindowChoice>()?;
    let mut window_groupings: Vec<String> = Vec::new();
    for grouping in &block.window_groupings {
        if find(grouping).is_none() {
            return Err(format!(
                "window_groupings '{grouping}' is not a dimension of entity '{}'",
                entity.name
            ));
        }
        if *grouping == block.dimension {
            return Err(format!("window_groupings cannot include the dimension '{grouping}'"));
        }
        if window_groupings.contains(grouping) {
            return Err(format!("window_groupings lists '{grouping}' twice"));
        }
        window_groupings.push(grouping.clone());
    }
    Ok(NonAdditiveOut {
        dimension: block.dimension.clone(),
        window_choice: window_choice.as_str().to_string(),
        window_groupings,
    })
}

/// Add a measure restored from the COGINITI extension to entity `anchor`,
/// with the metric's name, label, type, description, synonyms and hidden flag
/// over the `shape` the restore built. A field of that name already in the
/// entity skips the metric instead.
#[allow(clippy::too_many_arguments)]
fn push_restored_measure(
    metric: &Metric,
    coginiti: &extensions::CoginitiExtension,
    anchor: &str,
    shape: MeasureOut,
    model_scope: Option<&str>,
    entities: &mut IndexMap<String, EntityOut>,
    counts: &mut ImportCounts,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let name = restored_name(
        coginiti.original_name.as_deref(),
        &metric.name,
        "metric",
        model_scope,
        diagnostics,
    );
    let entity = entities.get_mut(anchor).expect("the restore checked the anchor");
    if entity.dimensions.iter().any(|d| d.name == name) || entity.measures.iter().any(|m| m.name == name) {
        counts.skipped_metric_count += 1;
        diagnostics.push(
            Diagnostic::new(
                Severity::Warning,
                codes::METRIC_NAME_COLLISION,
                format!(
                    "metric '{}' was skipped: entity '{}' already has a field named '{}'",
                    metric.name, anchor, name
                ),
            )
            .with_model(model_scope)
            .with_item(&metric.name),
        );
        return;
    }
    let synonyms = take_synonyms(
        metric.ai_context.as_ref(),
        model_scope,
        None,
        Some(&metric.name),
        diagnostics,
    );
    entity.measures.push(MeasureOut {
        name,
        label: coginiti.label.clone(),
        data_type: map_datatype(metric.datatype).to_string(),
        description: metric.description.clone(),
        synonyms,
        hidden: coginiti.hidden.unwrap_or(false),
        ..shape
    });
}

// ---------------------------------------------------------------------------
// Metric expression parsing (single-dataset, single-aggregation)
// ---------------------------------------------------------------------------

/// The dataset the COGINITI extension names as a metric's owner. It anchors
/// an aggregate whose argument names no dataset (`COUNT(1)`), and one that
/// reaches related datasets as well (a measure `expr` or folded `filter`
/// over a joined entity): smdl measures may reference a related entity's
/// fields, so only the owner's own qualifier is stripped.
#[derive(Clone, Copy)]
struct Anchor<'a> {
    dataset: &'a str,
    adjacency: &'a HashMap<String, HashSet<String>>,
}

#[derive(Debug, Clone, PartialEq)]
struct ParsedMetric {
    dataset: String,
    aggregation_type: &'static str,
    inner_expr: String,
    /// A `FILTER (WHERE ...)` predicate on the aggregate, qualifier stripped:
    /// it is exactly an smdl measure `filter`.
    filter: Option<String>,
}

/// One aggregate call lifted out of a composite metric, and the identifier
/// that stands in for it in the formula until the leaf measure has a name.
#[derive(Debug, Clone)]
struct CompositeLeaf {
    placeholder: String,
    parsed: ParsedMetric,
}

/// A metric that is arithmetic over aggregate calls, on one dataset or on
/// several: `SUM(a.x) / NULLIF(COUNT(DISTINCT b.y), 0)`. It imports as one
/// hidden plain measure per distinct aggregate call, on the dataset that
/// call aggregates, plus a derived measure that combines them. The engine
/// aggregates each leaf at its own grain and joins, which is what the
/// metric means. The explicit smdl form (the aggregates written into one
/// `expr`) is not used: the loader flags a measure with no logical
/// reference as an invalid definition and refuses to query it.
#[derive(Debug, Clone)]
struct CompositeMetric {
    /// The formula with every aggregate call replaced by its leaf's placeholder.
    formula: String,
    /// Distinct aggregate calls, in source order.
    leaves: Vec<CompositeLeaf>,
}

enum MetricShape {
    Single(ParsedMetric),
    Composite(CompositeMetric),
}

const SUPPORTED_AGGREGATES: &str = "SUM, COUNT, COUNT DISTINCT, AVG, MIN, MAX, MEDIAN";

/// Classify and parse a metric expression: a single aggregate call over one
/// dataset, or arithmetic over several such calls. The dialect matches the
/// platform the expression was selected for, so platform-specific syntax
/// (e.g. `::` casts) parses.
fn parse_metric(
    expr_sql: &str,
    // Text the leaf names are built from; the stem must dodge it too.
    metric_name: &str,
    dataset_names: &HashSet<String>,
    field_owners: &HashMap<String, Vec<String>>,
    single_dataset: Option<&str>,
    anchor: Option<Anchor<'_>>,
    dialect: &dyn crate::sqlparser::dialect::Dialect,
) -> Result<MetricShape, String> {
    let expr = parse_expression(expr_sql, dialect).map_err(|error| format!("expression does not parse: {error}"))?;
    if let SqlAst::Expr::Function(function) = &expr {
        if aggregate_name(function).is_some() {
            return parse_aggregate_call(function, dataset_names, field_owners, single_dataset, anchor)
                .map(MetricShape::Single);
        }
    }
    parse_composite_metric(&expr, metric_name, dataset_names, field_owners, single_dataset).map(MetricShape::Composite)
}

/// Lift every aggregate call out of `expr`. Each call is validated exactly as
/// a single-aggregate metric is, so it can become a plain measure on its
/// dataset. What remains between the calls must be free of column
/// references: a column outside an aggregate has no row to come from once
/// the leaves are aggregated.
/// A placeholder stem occurring nowhere in `source`. Splices are textual, so
/// a stem the author already used would rewrite their name.
fn unique_stem(base: &str, source: &str) -> String {
    let mut stem = base.to_string();
    while source.contains(&stem) {
        stem.push('_');
    }
    stem
}

fn parse_composite_metric(
    expr: &SqlAst::Expr,
    metric_name: &str,
    dataset_names: &HashSet<String>,
    field_owners: &HashMap<String, Vec<String>>,
    single_dataset: Option<&str>,
) -> Result<CompositeMetric, String> {
    use crate::sqlparser::ast::{visit_expressions, visit_expressions_mut};

    // The walk below is post-order, so an aggregate nested in another would
    // be lifted first and leave the outer call over a placeholder. Reject
    // nesting on the untouched tree.
    let mut nested: Option<String> = None;
    let _ = visit_expressions(expr, |node: &SqlAst::Expr| {
        if let SqlAst::Expr::Function(function) = node {
            if aggregate_name(function).is_some() {
                let mut inner_aggregate = None;
                let _ = visit_expressions(&function.args, |inner: &SqlAst::Expr| {
                    if let SqlAst::Expr::Function(inner_function) = inner {
                        if aggregate_name(inner_function).is_some() {
                            inner_aggregate = Some(inner_function.name.to_string());
                            return ControlFlow::Break(());
                        }
                    }
                    ControlFlow::<()>::Continue(())
                });
                if let Some(name) = inner_aggregate {
                    nested = Some(name);
                    return ControlFlow::Break(());
                }
            }
        }
        ControlFlow::<()>::Continue(())
    });
    if let Some(name) = nested {
        return Err(format!("nested aggregate '{name}' is not supported"));
    }

    let mut formula = expr.clone();
    let stem = unique_stem("__ossie_leaf_", &format!("{} {metric_name}", expr));
    let mut leaves: Vec<CompositeLeaf> = Vec::new();
    let mut failure: Option<String> = None;
    let _ = visit_expressions_mut(&mut formula, |node: &mut SqlAst::Expr| {
        let SqlAst::Expr::Function(function) = node else {
            return ControlFlow::Continue(());
        };
        if aggregate_name(function).is_none() {
            if function.over.is_some() {
                failure = Some(format!(
                    "a window clause (OVER) on '{}' has no smdl form",
                    function.name
                ));
                return ControlFlow::Break(());
            }
            return ControlFlow::Continue(());
        }
        match parse_aggregate_call(function, dataset_names, field_owners, single_dataset, None) {
            Ok(parsed) => {
                let placeholder = match leaves.iter().find(|leaf| leaf.parsed == parsed) {
                    Some(leaf) => leaf.placeholder.clone(),
                    None => {
                        let placeholder = format!("{stem}{}__", leaves.len());
                        leaves.push(CompositeLeaf {
                            placeholder: placeholder.clone(),
                            parsed,
                        });
                        placeholder
                    }
                };
                // the walk continues into the new node, which has no children:
                // the call's argument is never resolved a second time
                *node = SqlAst::Expr::Identifier(SqlAst::Ident::new(placeholder));
                ControlFlow::Continue(())
            }
            Err(reason) => {
                failure = Some(format!("in '{function}': {reason}"));
                ControlFlow::Break(())
            }
        }
    });
    if let Some(reason) = failure {
        return Err(reason);
    }
    if leaves.is_empty() {
        return Err(match expr {
            SqlAst::Expr::Function(function) => format!(
                "'{}' is not a supported aggregate (supported: {SUPPORTED_AGGREGATES})",
                function.name
            ),
            _ => format!("expression aggregates nothing; a metric needs at least one of {SUPPORTED_AGGREGATES}"),
        });
    }

    let mut stray: Option<String> = None;
    // The placeholders actually inserted, not their shape: a prefix test
    // would wave through an author identifier that looks like one.
    let placeholders: HashSet<&str> = leaves.iter().map(|leaf| leaf.placeholder.as_str()).collect();
    let _ = visit_expressions(&formula, |node: &SqlAst::Expr| {
        match node {
            SqlAst::Expr::Identifier(ident) if !placeholders.contains(ident.value.as_str()) => {
                stray = Some(ident.value.clone());
                return ControlFlow::Break(());
            }
            SqlAst::Expr::CompoundIdentifier(parts) => {
                stray = Some(parts.iter().map(|p| p.value.as_str()).collect::<Vec<_>>().join("."));
                return ControlFlow::Break(());
            }
            _ => {}
        }
        ControlFlow::<()>::Continue(())
    });
    if let Some(column) = stray {
        return Err(format!(
            "column reference '{column}' is outside an aggregate; every column of a metric must be aggregated"
        ));
    }

    Ok(CompositeMetric {
        formula: formula.to_string(),
        leaves,
    })
}

const AGGREGATES: [(&str, &str); 6] = [
    ("SUM", "sum"),
    ("COUNT", "count"),
    ("AVG", "avg"),
    ("MIN", "min"),
    ("MAX", "max"),
    ("MEDIAN", "median"),
];

fn aggregate_name(function: &SqlAst::Function) -> Option<&'static str> {
    let name = function.name.0.last()?.to_string().to_ascii_uppercase();
    AGGREGATES.iter().find(|(sql, _)| *sql == name).map(|(_, smdl)| *smdl)
}

/// Parse a metric expression of the form `AGG(<row-level expr over one
/// dataset>)`, optionally with `FILTER (WHERE <predicate over the same
/// dataset>)`. Anything else is rejected with a reason for the diagnostic;
/// in particular a window clause, `WITHIN GROUP` and a null treatment are
/// rejected rather than dropped, because the plain aggregate that would
/// remain computes a different number under the same name. The dialect
/// matches the platform the expression was selected for, so
/// platform-specific syntax (e.g. `::` casts) parses.
#[cfg(test)]
fn parse_single_aggregate(
    expr_sql: &str,
    dataset_names: &HashSet<String>,
    field_owners: &HashMap<String, Vec<String>>,
    single_dataset: Option<&str>,
    dialect: &dyn crate::sqlparser::dialect::Dialect,
) -> Result<ParsedMetric, String> {
    let expr = parse_expression(expr_sql, dialect).map_err(|error| format!("expression does not parse: {error}"))?;

    let SqlAst::Expr::Function(function) = &expr else {
        return Err("expression is not a single aggregate function call".to_string());
    };
    parse_aggregate_call(function, dataset_names, field_owners, single_dataset, None)
}

/// Validate one aggregate call and anchor it to a dataset. Shared by the
/// single-aggregate metric and by every leaf of a composite one.
fn parse_aggregate_call(
    function: &SqlAst::Function,
    dataset_names: &HashSet<String>,
    field_owners: &HashMap<String, Vec<String>>,
    single_dataset: Option<&str>,
    anchor: Option<Anchor<'_>>,
) -> Result<ParsedMetric, String> {
    let Some(mut aggregation_type) = aggregate_name(function) else {
        return Err(format!(
            "'{}' is not a supported aggregate (supported: {SUPPORTED_AGGREGATES})",
            function.name
        ));
    };

    if function.over.is_some() {
        return Err(
            "a window clause (OVER) has no smdl form; the metric was not imported as a plain aggregate".to_string(),
        );
    }
    if !function.within_group.is_empty() {
        return Err("WITHIN GROUP has no smdl form".to_string());
    }
    if let Some(treatment) = &function.null_treatment {
        return Err(format!("{treatment} has no smdl form"));
    }

    let SqlAst::FunctionArguments::List(argument_list) = &function.args else {
        return Err("aggregate call has no argument list".to_string());
    };
    if let Some(treatment) = &argument_list.duplicate_treatment {
        match (aggregation_type, treatment) {
            ("count", SqlAst::DuplicateTreatment::Distinct) => aggregation_type = "count_distinct",
            (_, SqlAst::DuplicateTreatment::Distinct) => {
                return Err("DISTINCT is only supported with COUNT".to_string());
            }
            (_, SqlAst::DuplicateTreatment::All) => {}
        }
    }
    if argument_list.args.len() != 1 {
        return Err("aggregate must have exactly one argument".to_string());
    }
    let (dataset, inner_expr) = match &argument_list.args[0] {
        SqlAst::FunctionArg::Unnamed(SqlAst::FunctionArgExpr::Expr(inner)) => {
            let mut datasets: HashSet<String> = HashSet::new();
            validate_inner(inner, dataset_names, field_owners, single_dataset, &mut datasets)?;
            let mut referenced: Vec<String> = datasets.into_iter().collect();
            let dataset = match referenced.len() {
                0 => match single_dataset.or(anchor.map(|anchor| anchor.dataset)) {
                    Some(only) => only.to_string(),
                    None => return Err("expression references no dataset columns".to_string()),
                },
                1 => referenced.pop().expect("length checked"),
                _ => {
                    referenced.sort();
                    match anchor.filter(|anchor| referenced.iter().any(|name| name == anchor.dataset)) {
                        Some(anchor) => {
                            if let Some(unreachable) = referenced.iter().find(|name| {
                                *name != anchor.dataset && !related(anchor.adjacency, anchor.dataset, name)
                            }) {
                                return Err(format!(
                                    "expression reaches '{unreachable}', and the semantic model has no relationship \
                                     path to it from '{}'",
                                    anchor.dataset
                                ));
                            }
                            anchor.dataset.to_string()
                        }
                        None => {
                            return Err(format!(
                                "expression spans multiple datasets ({}); only single-dataset metrics are importable",
                                referenced.join(", ")
                            ));
                        }
                    }
                }
            };
            let mut inner = inner.clone();
            strip_qualifier(&mut inner, &dataset);
            (dataset, inner.to_string())
        }
        SqlAst::FunctionArg::Unnamed(SqlAst::FunctionArgExpr::Wildcard) => {
            // COUNT(*) counts rows of exactly one dataset; unambiguous
            // only when the model has exactly one.
            if aggregation_type != "count" {
                return Err("'*' is only supported with COUNT".to_string());
            }
            let Some(only) = single_dataset else {
                return Err(
                    "COUNT(*) is ambiguous in a multi-dataset model; qualify it as COUNT(dataset.*)".to_string(),
                );
            };
            (only.to_string(), "1".to_string())
        }
        SqlAst::FunctionArg::Unnamed(SqlAst::FunctionArgExpr::QualifiedWildcard(name)) => {
            if aggregation_type != "count" {
                return Err("'*' is only supported with COUNT".to_string());
            }
            let dataset = name.to_string();
            if !dataset_names.contains(&dataset) {
                return Err(format!(
                    "'{dataset}.*' does not reference a dataset of this semantic model"
                ));
            }
            (dataset, "1".to_string())
        }
        _ => return Err("named aggregate arguments are not supported".to_string()),
    };

    // `AGG(x) FILTER (WHERE p)` is `SUM(CASE WHEN p THEN x END)` is an smdl
    // measure with `filter = "p"`: exact, as long as `p` stays on the
    // aggregate's own dataset.
    let filter = match &function.filter {
        None => None,
        Some(predicate) => {
            let mut datasets: HashSet<String> = HashSet::new();
            validate_inner(predicate, dataset_names, field_owners, single_dataset, &mut datasets)
                .map_err(|reason| format!("in FILTER (WHERE ...): {reason}"))?;
            if let Some(other) = datasets.iter().find(|name| **name != dataset) {
                return Err(format!(
                    "FILTER (WHERE ...) references dataset '{other}', but the aggregate is over '{dataset}'"
                ));
            }
            let mut predicate = (**predicate).clone();
            strip_qualifier(&mut predicate, &dataset);
            Some(predicate.to_string())
        }
    };

    Ok(ParsedMetric {
        dataset,
        aggregation_type,
        inner_expr,
        filter,
    })
}

/// Walk the aggregate's argument: every column reference must be
/// `dataset.column` over a known dataset, and no nested aggregates.
fn validate_inner(
    expr: &SqlAst::Expr,
    dataset_names: &HashSet<String>,
    field_owners: &HashMap<String, Vec<String>>,
    single_dataset: Option<&str>,
    referenced: &mut HashSet<String>,
) -> Result<(), String> {
    use crate::sqlparser::ast::visit_expressions;
    let outcome = visit_expressions(expr, |node: &SqlAst::Expr| {
        match node {
            SqlAst::Expr::Identifier(ident) => {
                if let Some(only) = single_dataset {
                    referenced.insert(only.to_string());
                } else {
                    match field_owners.get(&ident.value).map(Vec::as_slice) {
                        Some([owner]) => {
                            referenced.insert(owner.clone());
                        }
                        Some(owners) => {
                            return ControlFlow::Break(format!(
                                "column reference '{}' is not qualified and {} datasets declare such a field",
                                ident.value,
                                owners.len()
                            ));
                        }
                        _ => {
                            return ControlFlow::Break(format!(
                                "column reference '{}' is not qualified and no dataset declares such a field",
                                ident.value
                            ));
                        }
                    }
                }
            }
            SqlAst::Expr::CompoundIdentifier(parts) => {
                if parts.len() == 2 && dataset_names.contains(&parts[0].value) {
                    referenced.insert(parts[0].value.clone());
                } else {
                    return ControlFlow::Break(format!(
                        "'{}' does not reference a dataset of this semantic model",
                        parts.iter().map(|p| p.value.as_str()).collect::<Vec<_>>().join(".")
                    ));
                }
            }
            SqlAst::Expr::Function(function) => {
                if aggregate_name(function).is_some() {
                    return ControlFlow::Break(format!("nested aggregate '{}' is not supported", function.name));
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    });
    match outcome {
        ControlFlow::Continue(()) => Ok(()),
        ControlFlow::Break(reason) => Err(reason),
    }
}

/// Whether a stashed entity-local expression is restorable: it parses
/// and references only the anchored dataset (bare identifiers, or
/// `dataset.column` over the anchor), with no nested aggregates.
fn entity_local(sql: &str, dataset: &str, dialect: &dyn crate::sqlparser::dialect::Dialect) -> bool {
    let names: HashSet<String> = [dataset.to_string()].into();
    let mut referenced = HashSet::new();
    parse_expression(sql, dialect)
        .map(|expr| validate_inner(&expr, &names, &HashMap::new(), Some(dataset), &mut referenced).is_ok())
        .unwrap_or(false)
}

/// Whether a stashed measure filter is restorable on `dataset`: it parses,
/// its bare identifiers are the dataset's own fields, and every
/// `other.column` names a dataset of this model. A filter over a related
/// entity is valid smdl; the semantic self-check confirms the join path.
fn filter_resolves(
    sql: &str,
    dataset: &str,
    dataset_names: &HashSet<String>,
    dialect: &dyn crate::sqlparser::dialect::Dialect,
) -> bool {
    let mut referenced = HashSet::new();
    parse_expression(sql, dialect)
        .map(|expr| validate_inner(&expr, dataset_names, &HashMap::new(), Some(dataset), &mut referenced).is_ok())
        .unwrap_or(false)
}

/// Rewrite `dataset.column` references to bare `column` — .smdl
/// expressions reference their own entity's columns unqualified.
fn strip_qualifier(expr: &mut SqlAst::Expr, dataset: &str) {
    use crate::sqlparser::ast::visit_expressions_mut;
    let _ = visit_expressions_mut(expr, |node: &mut SqlAst::Expr| {
        if let SqlAst::Expr::CompoundIdentifier(parts) = node {
            if parts.len() == 2 && parts[0].value == dataset {
                *node = SqlAst::Expr::Identifier(parts[1].clone());
            }
        }
        ControlFlow::<()>::Continue(())
    });
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// The dialect token of a platform: what export labels its expressions with
/// and what import prefers. Aliases resolve through the platform registry, so
/// every Microsoft SQL platform is `MSSQL`. DataFusion and an unregistered
/// platform have none.
pub(crate) fn preferred_dialect(platform: &str) -> Option<OssieDialect> {
    let platform = crate::sql::platform_for(platform).ok()?;
    match platform.name() {
        "snowflake" => Some(OssieDialect::Snowflake),
        "bigquery" => Some(OssieDialect::BigQuery),
        "databricks" => Some(OssieDialect::Databricks),
        "postgres" => Some(OssieDialect::Postgres),
        "redshift" => Some(OssieDialect::Redshift),
        "yellowbrick" => Some(OssieDialect::Yellowbrick),
        "ms sql" => Some(OssieDialect::MsSql),
        "oracle" => Some(OssieDialect::Oracle),
        "db2 warehouse" => Some(OssieDialect::Db2),
        "netezza" => Some(OssieDialect::Netezza),
        "teradata" => Some(OssieDialect::Teradata),
        _ => None,
    }
}

/// Dialect fallback chain: platform-matched dialect, then ANSI_SQL, then
/// the portable OSSIE_SQL_2026 in the `sql` key. An `OSSIE_SQL_2026` entry
/// of `nonportable_dialects` is opaque like any other (apache/ossie#868)
/// and never read.
fn select_expression<'e>(expression: &'e Expression, options: &ImportOptions) -> Option<&'e str> {
    let preferred = preferred_dialect(&options.platform);
    let find = |dialect: OssieDialect| {
        expression
            .nonportable_dialects
            .iter()
            .find(|entry| entry.dialect == dialect)
            .map(|entry| entry.expression.as_str())
    };
    preferred
        .and_then(find)
        .or_else(|| find(OssieDialect::AnsiSql))
        .or(expression.sql.as_deref())
}

fn map_datatype(datatype: Option<OssieDataType>) -> &'static str {
    match datatype {
        Some(OssieDataType::String) => "text",
        Some(OssieDataType::Integer) => "integer",
        Some(OssieDataType::Decimal) => "decimal",
        Some(OssieDataType::Float) => "float",
        Some(OssieDataType::Boolean) => "bool",
        Some(OssieDataType::Date) => "date",
        // No time-of-day type in .smdl; calling it datetime would invent
        // date semantics.
        Some(OssieDataType::Time) => "text",
        Some(OssieDataType::DateTime) => "datetime",
        // Timezone distinction is lost (documented).
        Some(OssieDataType::DateTimeTz) => "datetime",
        Some(OssieDataType::Opaque) | None => "text",
    }
}

/// Map `ai_context.synonyms`; report every other ai_context form as
/// dropped. No salvage heuristics.
fn take_synonyms(
    ai_context: Option<&AiContext>,
    model_scope: Option<&str>,
    dataset: Option<&str>,
    item: Option<&str>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<String> {
    let scoped = |diagnostic: Diagnostic| {
        let mut diagnostic = diagnostic.with_model(model_scope);
        if let Some(dataset) = dataset {
            diagnostic = diagnostic.with_dataset(dataset);
        }
        if let Some(item) = item {
            diagnostic = diagnostic.with_item(item);
        }
        diagnostic
    };
    let Some(ai_context) = ai_context else {
        return Vec::new();
    };
    let (synonyms, dropped): (Vec<String>, Option<&str>) = match ai_context {
        AiContext::Text(_) => (Vec::new(), Some("plain-string ai_context")),
        AiContext::Structured(structured) => {
            let dropped = (structured.instructions.is_some() || !structured.examples.is_empty())
                .then_some("ai_context instructions/examples");
            (structured.synonyms.clone(), dropped)
        }
    };
    if let Some(what) = dropped {
        diagnostics.push(scoped(Diagnostic::new(
            Severity::Warning,
            codes::DROPPED_AI_CONTEXT,
            format!("{} have no .smdl equivalent and were dropped", what),
        )));
    }
    // Mirror the provider's synonym validation (no empties, no
    // case-insensitive duplicates): dropping one bad synonym with a
    // warning beats failing the whole import in the self-check.
    let mut kept: Vec<String> = Vec::new();
    for synonym in synonyms {
        if synonym.trim().is_empty() {
            diagnostics.push(scoped(Diagnostic::new(
                Severity::Warning,
                codes::INVALID_SYNONYM_DROPPED,
                "empty synonym was dropped".to_string(),
            )));
        } else if kept.iter().any(|existing| existing.eq_ignore_ascii_case(&synonym)) {
            diagnostics.push(scoped(Diagnostic::new(
                Severity::Warning,
                codes::INVALID_SYNONYM_DROPPED,
                format!("duplicate synonym '{}' was dropped (case-insensitive)", synonym),
            )));
        } else {
            kept.push(synonym);
        }
    }
    kept
}

fn report_extensions(
    scan: &extensions::ExtensionScan,
    model_scope: Option<&str>,
    dataset: Option<&str>,
    item: Option<&str>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let scoped = |diagnostic: Diagnostic| {
        let mut diagnostic = diagnostic.with_model(model_scope);
        if let Some(dataset) = dataset {
            diagnostic = diagnostic.with_dataset(dataset);
        }
        if let Some(item) = item {
            diagnostic = diagnostic.with_item(item);
        }
        diagnostic
    };
    if !scan.foreign_vendors.is_empty() {
        let summary = scan
            .foreign_vendors
            .iter()
            .map(|(vendor, count)| format!("{vendor} ({count})"))
            .collect::<Vec<_>>()
            .join(", ");
        diagnostics.push(scoped(Diagnostic::new(
            Severity::Warning,
            codes::FOREIGN_EXTENSION_DROPPED,
            format!(".smdl cannot preserve custom extensions; dropped entries from: {summary}"),
        )));
    }
    for error in &scan.malformed_coginiti {
        diagnostics.push(scoped(Diagnostic::new(
            Severity::Warning,
            codes::MALFORMED_COGINITI_EXTENSION,
            format!("COGINITI extension payload is not valid JSON and was ignored: {error}"),
        )));
    }
}

/// Semantic self-check: run the generated files through the provider's
/// real load path (parse, entity conversion, relationship validation,
/// graph build). Anything the layer would reject at load time — content
/// copied verbatim from the document or a COGINITI extension included —
/// fails the import here instead of at first use.
///
/// When the target folder is inside an existing layer, the check also
/// runs on the union with that layer's current files, because the layer
/// is one entity namespace: a generated entity that already exists
/// there, or a relationship the union cannot resolve, would break the
/// layer after the write. Attribution matters for the user: a union
/// failure is reported as a conflict only when the existing files are
/// valid on their own; otherwise the layer was already broken and the
/// failure says so. The union is checked first so an existing layer
/// whose only problem the import fixes (a dangling reference to a
/// dataset the document brings) does not block that import.
fn self_check(files: &[LayerFile], existing_files: &[LayerFile], platform: &str) -> Result<(), ImportFailure> {
    let generated = layer_files(files);
    if let Err(error) = MetadataProvider::validate_layer_files(&generated, platform) {
        return Err(self_check_failure(
            codes::GENERATED_SMDL_INVALID,
            format!("generated model failed load-time validation: {error}"),
            None,
        ));
    }
    if existing_files.is_empty() {
        return Ok(());
    }

    let mut union = layer_files(existing_files);
    union.extend(generated);
    let Err(union_error) = MetadataProvider::validate_layer_files(&union, platform) else {
        return Ok(());
    };
    if let Err(existing_error) = MetadataProvider::validate_layer_files(&layer_files(existing_files), platform) {
        // Stricter than the engine's own load, which keys entities
        // case-sensitively, so this must not claim the layer is broken.
        let reason = match &existing_error {
            MetadataProviderError::DuplicateEntity { name, files } => format!(
                "the target layer already defines entity '{name}' in more than one file ({}); \
                 the import compares entity names case-insensitively, as the catalog does, so it \
                 cannot add to this layer even where the engine loads it",
                files.join(", ")
            ),
            other => format!("the target layer fails load-time validation before the import: {other}"),
        };
        return Err(self_check_failure(codes::EXISTING_LAYER_INVALID, reason, None));
    }
    let failing_dataset = match &union_error {
        MetadataProviderError::DuplicateEntity { name, .. } => Some(name.clone()),
        _ => None,
    };
    Err(self_check_failure(
        codes::LAYER_CONFLICT,
        format!("generated model conflicts with the target layer's existing content: {union_error}"),
        failing_dataset,
    ))
}

/// File a stashed block goes to when it names no usable file of its own.
const ACCESS_POLICY_FILE: &str = "access_policy.smdl";

/// Write back the access policy a Coginiti export stashed, each block into the
/// file it was authored in and in the order the layer had it. A block whose
/// file is a generated entity file goes into that file, after the entity, so
/// a file name cannot collide. Each block is checked on the layer the import
/// builds — the generated files, the blocks accepted before it and the target
/// layer's files — and one that would not load is left out with a warning
/// instead of failing the import: the entities stand without it. Blocks are
/// checked in dependency order (connection parameters, templates, tenancy,
/// domains), whatever their order in the files.
fn restore_access_policy(
    blocks: &[PolicyBlock],
    model_scope: Option<&str>,
    files: Vec<LayerFile>,
    options: &ImportOptions,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<LayerFile> {
    let existing = layer_files(&options.existing_files);

    // A connection parameter governs nothing, and one the layer already
    // declares serves the restored filters as it is.
    let declared: HashSet<String> = options
        .existing_files
        .iter()
        .filter_map(|file| {
            let mut source_map = crate::metadata::SourceMap::default();
            let spans = source_map.add_file(file.relative_path.clone(), file.content.clone());
            crate::metadata::SmdlFile::parse(&file.content, &spans).ok()
        })
        .flat_map(|file| file.connection_parameters.into_keys())
        .collect();

    let rank = |block: &PolicyBlock| match block.kind.as_str() {
        PolicyBlock::CONNECTION_PARAMETER => 0,
        PolicyBlock::DOMAIN_TEMPLATE => 1,
        PolicyBlock::TENANCY => 2,
        _ => 3,
    };
    let mut checking: Vec<usize> = (0..blocks.len()).collect();
    checking.sort_by_key(|&index| rank(&blocks[index]));

    let mut accepted = vec![false; blocks.len()];
    for index in checking {
        let block = &blocks[index];
        let already_declared = block.kind == PolicyBlock::CONNECTION_PARAMETER
            && block.name.as_ref().is_some_and(|name| declared.contains(name));
        if already_declared {
            continue;
        }
        let refusal = policy_block_shape(block).err().or_else(|| {
            accepted[index] = true;
            let mut union = layer_files(&place_policy(blocks, &accepted, model_scope, &files));
            union.extend(existing.iter().cloned());
            accepted[index] = false;
            MetadataProvider::validate_layer_files(&union, &options.platform)
                .err()
                .map(|error| error.to_string())
        });
        match refusal {
            None => accepted[index] = true,
            Some(why) => diagnostics.push(
                Diagnostic::new(
                    Severity::Warning,
                    codes::ACCESS_POLICY_NOT_RESTORED,
                    format!(
                        "{} from the COGINITI extension was not restored: {why}",
                        block.subject()
                    ),
                )
                .with_model(model_scope),
            ),
        }
    }

    let governing: Vec<&PolicyBlock> = blocks
        .iter()
        .zip(&accepted)
        .filter(|(block, accepted)| **accepted && block.kind != PolicyBlock::CONNECTION_PARAMETER)
        .map(|(block, _)| block)
        .collect();
    if governing.is_empty() {
        return files;
    }
    let mut targets: Vec<String> = Vec::new();
    for (block, _) in blocks.iter().zip(&accepted).filter(|(_, accepted)| **accepted) {
        let target = policy_path(block, model_scope);
        if !targets.contains(&target) {
            targets.push(target);
        }
    }
    diagnostics.push(
        Diagnostic::new(
            Severity::Info,
            codes::ACCESS_POLICY_RESTORED,
            format!(
                "restored {} from the COGINITI extension into '{}'",
                restored_summary(&governing),
                targets.join("', '")
            ),
        )
        .with_model(model_scope),
    );
    place_policy(blocks, &accepted, model_scope, &files)
}

/// Where a stashed block goes: its own file name, when it is a plain `.smdl`
/// name, else [`ACCESS_POLICY_FILE`]; inside the model's folder in a
/// multi-model document. Only the name is kept, so a stash cannot write
/// outside the import folder.
fn policy_path(block: &PolicyBlock, model_scope: Option<&str>) -> String {
    let file = block
        .file
        .as_deref()
        .filter(|file| {
            file.strip_suffix(".smdl")
                .is_some_and(|stem| !stem.is_empty() && invalid_name_reason(stem).is_none())
        })
        .unwrap_or(ACCESS_POLICY_FILE);
    match model_scope {
        Some(model_name) => format!("{model_name}/{file}"),
        None => file.to_string(),
    }
}

/// The generated files with the accepted blocks placed: appended to the
/// generated file of the same name, compared without regard to case as the
/// catalog does, or in a file of their own, in stash order.
fn place_policy(
    blocks: &[PolicyBlock],
    accepted: &[bool],
    model_scope: Option<&str>,
    files: &[LayerFile],
) -> Vec<LayerFile> {
    let mut placed = files.to_vec();
    for (block, _) in blocks.iter().zip(accepted).filter(|(_, accepted)| **accepted) {
        let path = policy_path(block, model_scope);
        let index = match placed
            .iter()
            .position(|file| file.relative_path.eq_ignore_ascii_case(&path))
        {
            Some(index) => index,
            None => {
                placed.push(LayerFile {
                    relative_path: path,
                    content: String::new(),
                });
                placed.len() - 1
            }
        };
        let file = &mut placed[index];
        let trimmed = file.content.trim_end().len();
        file.content.truncate(trimmed);
        if !file.content.is_empty() {
            file.content.push_str("\n\n");
        }
        file.content.push_str(block.smdl.trim());
        file.content.push('\n');
    }
    placed
}

/// The restored blocks by name, or by count once there are more than a few.
fn restored_summary(blocks: &[&PolicyBlock]) -> String {
    const NAMED: usize = 5;
    if blocks.len() <= NAMED {
        return blocks
            .iter()
            .map(|block| block.subject())
            .collect::<Vec<_>>()
            .join(", ");
    }
    let count = |kind: &str, one: &str, many: &str| match blocks.iter().filter(|block| block.kind == kind).count() {
        0 => None,
        1 => Some(format!("1 {one}")),
        n => Some(format!("{n} {many}")),
    };
    // a layer has one tenancy
    let tenancy = blocks
        .iter()
        .any(|block| block.kind == PolicyBlock::TENANCY)
        .then(|| "the tenancy".to_string());
    [
        tenancy,
        count(PolicyBlock::DOMAIN_TEMPLATE, "domain template", "domain templates"),
        count(PolicyBlock::DOMAIN, "domain", "domains"),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(", ")
}

/// A stashed block must be the one top-level block its `kind` and `name`
/// say, so the extension cannot carry an entity or a second block past the
/// translation.
fn policy_block_shape(block: &PolicyBlock) -> Result<(), String> {
    let mut source_map = crate::metadata::SourceMap::default();
    let spans = source_map.add_file(policy_path(block, None), block.smdl.clone());
    let file = crate::metadata::SmdlFile::parse(&block.smdl, &spans).map_err(|error| error.to_string())?;
    let mut found: Vec<(&str, Option<String>)> = Vec::new();
    found.extend(file.entities.keys().map(|name| ("entity", Some(name.clone()))));
    found.extend(
        file.connection_parameters
            .keys()
            .map(|name| (PolicyBlock::CONNECTION_PARAMETER, Some(name.clone()))),
    );
    found.extend(
        file.domain_templates
            .keys()
            .map(|name| (PolicyBlock::DOMAIN_TEMPLATE, Some(name.clone()))),
    );
    found.extend(file.tenancy.iter().map(|_| (PolicyBlock::TENANCY, None)));
    found.extend(
        file.domains
            .keys()
            .map(|name| (PolicyBlock::DOMAIN, Some(name.clone()))),
    );
    match found.as_slice() {
        [(kind, name)] if *kind == block.kind && *name == block.name => Ok(()),
        _ => Err(format!(
            "its smdl is not exactly one {} block{}",
            block.kind,
            block
                .name
                .as_ref()
                .map(|name| format!(" named '{name}'"))
                .unwrap_or_default()
        )),
    }
}

fn layer_files(files: &[LayerFile]) -> Vec<(String, String)> {
    files
        .iter()
        .map(|file| (file.relative_path.clone(), file.content.clone()))
        .collect()
}

fn self_check_failure(code: &'static str, reason: String, failing_dataset: Option<String>) -> ImportFailure {
    let mut failure = ImportFailure::new(ImportFailureStage::SemanticValidation, reason.clone());
    failure.failing_dataset = failing_dataset;
    failure.diagnostics.push(Diagnostic::new(Severity::Error, code, reason));
    failure
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::metadata::SmdlFile;
    use crate::sqlparser::dialect::GenericDialect;
    use serde_json::{json, Value};

    fn options() -> ImportOptions {
        ImportOptions {
            database: Some("analytics".into()),
            platform: "snowflake".into(),
            existing_files: Vec::new(),
        }
    }

    /// Fixtures are written in the 0.3.0 spelling. A document that declares
    /// 0.1.1 is first respelled the way that version writes it.
    pub(crate) fn run(document: &Value) -> Result<ImportSuccess, ImportFailure> {
        let mut document = document.clone();
        if document["version"] == "0.1.1" {
            legacy_spelling(&mut document);
        }
        import(&serde_json::to_vec(&document).unwrap(), &options())
    }

    /// `nonportable_extensions` back to `custom_extensions` with its `data`
    /// as a JSON string, and `nonportable_dialects` back to `dialects`.
    fn legacy_spelling(value: &mut Value) {
        match value {
            Value::Object(map) => {
                if let Some(mut extensions) = map.remove("nonportable_extensions") {
                    for extension in extensions.as_array_mut().into_iter().flatten() {
                        if extension["data"].is_object() {
                            extension["data"] = json!(extension["data"].to_string());
                        }
                    }
                    map.insert("custom_extensions".into(), extensions);
                }
                if let Some(dialects) = map.remove("nonportable_dialects") {
                    map.insert("dialects".into(), dialects);
                }
                map.values_mut().for_each(legacy_spelling);
            }
            Value::Array(items) => items.iter_mut().for_each(legacy_spelling),
            _ => {}
        }
    }

    pub(crate) fn run_ok(document: &Value) -> ImportSuccess {
        run(document).unwrap_or_else(|failure| panic!("expected success, got: {}", failure.failure_reason))
    }

    /// A COGINITI payload written as JSON text, as the `data` object 0.3.0
    /// carries.
    fn payload_object(payload: &str) -> Value {
        serde_json::from_str(payload).expect("test payload is JSON")
    }

    pub(crate) fn ansi_field(name: &str, expr: &str) -> Value {
        json!({
            "name": name,
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": expr}]}
        })
    }

    fn document(datasets: Value, relationships: Value, metrics: Value) -> Value {
        json!({
            "version": "0.3.0.dev0",
            "name": "sales",
            "datasets": datasets,
            "relationships": relationships,
            "metrics": metrics
        })
    }

    pub(crate) fn sales_document() -> Value {
        let mut order_id = ansi_field("order_id", "order_id");
        order_id["datatype"] = json!("Integer");
        let mut order_date = ansi_field("order_date", "order_date");
        order_date["datatype"] = json!("Date");
        order_date["dimension"] = json!({});
        let email = json!({
            "name": "email_normalized",
            "expression": {"nonportable_dialects": [
                {"dialect": "ANSI_SQL", "expression": "LOWER(email)"},
                {"dialect": "SNOWFLAKE", "expression": "LOWER(email)::VARCHAR"}
            ]},
            "datatype": "String",
            "label": "Email",
            "description": "Normalized email",
            "ai_context": {"synonyms": ["mail"]}
        });
        let mut customer_id = ansi_field("customer_id", "customer_id");
        customer_id["datatype"] = json!("Integer");
        let mut id = ansi_field("id", "id");
        id["datatype"] = json!("Integer");
        document(
            json!([
                {
                    "name": "orders",
                    "source": "analytics.public.orders",
                    "primary_key": ["order_id"],
                    "description": "Order transactions",
                    "ai_context": {"synonyms": ["purchases"]},
                    "fields": [order_id, order_date, customer_id, ansi_field("amount", "amount")]
                },
                {
                    "name": "customers",
                    "source": "analytics.public.customers",
                    "primary_key": ["id"],
                    "fields": [id, email]
                }
            ]),
            json!([{
                "name": "orders_to_customers",
                "from": "orders",
                "to": "customers",
                "from_columns": ["customer_id"],
                "to_columns": ["id"]
            }]),
            json!([{
                "name": "total_revenue",
                "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": "SUM(orders.amount)"}]},
                "datatype": "Decimal",
                "description": "Total revenue"
            }]),
        )
    }

    #[test]
    fn imports_a_complete_single_model_document() {
        let success = run_ok(&sales_document());

        assert_eq!(
            success
                .files
                .iter()
                .map(|f| f.relative_path.as_str())
                .collect::<Vec<_>>(),
            ["orders.smdl", "customers.smdl"]
        );
        assert_eq!(
            success.counts,
            ImportCounts {
                entity_count: 2,
                dimension_count: 6,
                measure_count: 1,
                relation_count: 1,
                ..Default::default()
            }
        );
        assert_eq!(
            success.diagnostics.iter().map(|d| d.code).collect::<Vec<_>>(),
            [codes::LOSSY_DATATYPE]
        );
        insta::assert_snapshot!("orders_smdl", success.files[0].content);
        insta::assert_snapshot!("customers_smdl", success.files[1].content);
    }

    #[test]
    fn a_blocking_failure_carries_the_warnings_gathered_before_it() {
        let mut doc = sales_document();
        doc["datasets"][0]["source"] = json!("SELECT 1");
        doc["datasets"][1]["source"] = json!("elsewhere.public.customers");
        let options = ImportOptions {
            database: Some("analytics".into()),
            platform: "postgres".into(),
            existing_files: Vec::new(),
        };

        let failure =
            import(serde_yaml_bw::to_string(&doc).unwrap().as_bytes(), &options).expect_err("database mismatch");

        assert_eq!(failure.stage, ImportFailureStage::DatabaseMismatch);
        let codes_seen: Vec<&str> = failure.diagnostics.iter().map(|d| d.code).collect();
        assert!(codes_seen.contains(&codes::DATABASE_MISMATCH), "{codes_seen:?}");
        assert!(codes_seen.contains(&codes::QUERY_SOURCE_UNCHECKED), "{codes_seen:?}");
    }

    #[test]
    fn a_placeholder_stem_steps_around_a_name_that_looks_like_one() {
        assert_eq!(unique_stem("__ossie_leaf_", "SUM(orders.amount)"), "__ossie_leaf_");
        assert_eq!(
            unique_stem("__ossie_leaf_", "SUM(__ossie_leaf_0__) / COUNT(x)"),
            "__ossie_leaf__"
        );
        assert_eq!(
            unique_stem("__ossie_leaf_", "SUM(__ossie_leaf_0__) + __ossie_leaf__1__"),
            "__ossie_leaf___"
        );
    }

    #[test]
    fn a_relationship_name_that_is_not_an_identifier_is_rejected() {
        let mut doc = sales_document();
        doc["relationships"][0]["name"] = json!("orders to customers");

        let failure = run(&doc).expect_err("non-identifier relationship name");

        assert_eq!(failure.stage, ImportFailureStage::SemanticValidation);
        assert!(
            failure.failure_reason.contains("orders to customers"),
            "{}",
            failure.failure_reason
        );
        assert!(failure.diagnostics.iter().any(|d| d.code == codes::INVALID_NAME));
    }

    #[test]
    fn an_existing_layer_the_engine_loads_is_not_called_broken() {
        let existing = vec![
            LayerFile {
                relative_path: "Orders.smdl".into(),
                content: "entity \"Orders\" {\n  table_name = \"orders\"\n  dimension \"id\" {\n    type = \"integer\"\n    expr = \"id\"\n  }\n}\n".into(),
            },
            LayerFile {
                relative_path: "orders.smdl".into(),
                content: "entity \"orders\" {\n  table_name = \"orders\"\n  dimension \"id\" {\n    type = \"integer\"\n    expr = \"id\"\n  }\n}\n".into(),
            },
        ];
        let options = ImportOptions {
            database: None,
            platform: "postgres".into(),
            existing_files: existing,
        };

        let failure = import(
            serde_yaml_bw::to_string(&sales_document()).unwrap().as_bytes(),
            &options,
        )
        .expect_err("case collision in the target layer");

        assert!(failure
            .diagnostics
            .iter()
            .any(|d| d.code == codes::EXISTING_LAYER_INVALID));
        assert!(
            failure.failure_reason.contains("case-insensitively"),
            "{}",
            failure.failure_reason
        );
    }

    #[test]
    fn a_document_that_declares_its_datatypes_reports_no_type_loss() {
        let doc = json!({
            "version": "0.3.0.dev0",
            "name": "sales",
            "datasets": [{
                "name": "orders",
                "source": "public.orders",
                "fields": [{
                    "name": "order_id",
                    "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": "order_id"}]},
                    "datatype": "Integer",
                }],
            }],
            "metrics": [{
                "name": "total",
                "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": "SUM(orders.amount)"}]},
                "datatype": "Decimal",
            }],
        });

        let success = run_ok(&doc);

        assert!(
            !success.diagnostics.iter().any(|d| d.code == codes::LOSSY_DATATYPE),
            "unexpected: {:?}",
            success.diagnostics
        );
    }

    #[test]
    fn an_untyped_document_reports_the_types_it_invented() {
        let success = run_ok(&sales_document());

        let note = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::LOSSY_DATATYPE)
            .expect("the type-loss warning");
        assert!(note.message.contains("typed as text"), "{}", note.message);
        assert!(note.message.contains("field 'orders.amount'"), "{}", note.message);
    }

    #[test]
    fn an_untyped_hidden_field_is_named_as_one() {
        let mut doc = sales_document();
        doc["datasets"][0]["fields"][3]["nonportable_extensions"] =
            json!([{"vendor_name": "COGINITI", "data": {"hidden": true, "v": 1}}]);

        let success = run_ok(&doc);

        let note = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::LOSSY_DATATYPE)
            .expect("the type-loss warning");
        assert!(
            note.message.contains("hidden field 'orders.amount'"),
            "{}",
            note.message
        );
    }

    #[test]
    fn snowflake_dialect_preferred_over_ansi() {
        let success = run_ok(&sales_document());
        assert!(success.files[1].content.contains("LOWER(email)::VARCHAR"));
    }

    #[test]
    fn database_mismatch_blocks_the_import() {
        let doc = document(
            json!([{"name": "orders", "source": "other_db.public.orders"}]),
            json!([]),
            json!([]),
        );
        let failure = run(&doc).unwrap_err();
        assert_eq!(failure.stage, ImportFailureStage::DatabaseMismatch);
        assert_eq!(failure.failing_dataset.as_deref(), Some("orders"));
    }

    #[test]
    fn database_comparison_is_case_insensitive() {
        let doc = document(
            json!([{"name": "orders", "source": "ANALYTICS.public.orders"}]),
            json!([]),
            json!([]),
        );
        assert!(run(&doc).is_ok());
    }

    #[test]
    fn unknown_project_database_warns_instead_of_blocking() {
        let doc = document(
            json!([{"name": "orders", "source": "other_db.public.orders"}]),
            json!([]),
            json!([]),
        );
        let opts = ImportOptions {
            database: None,
            platform: "snowflake".into(),
            existing_files: Vec::new(),
        };
        let success = import(&serde_json::to_vec(&doc).unwrap(), &opts).unwrap();
        assert!(success.diagnostics.iter().any(|d| d.code == codes::DATABASE_UNVERIFIED));
    }

    #[test]
    fn query_source_becomes_query_entity_with_warning() {
        let doc = document(
            json!([{"name": "daily", "source": "SELECT day, SUM(x) AS x FROM t GROUP BY day"}]),
            json!([]),
            json!([]),
        );
        let success = run_ok(&doc);
        assert!(success.files[0].content.contains("query ="));
        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::QUERY_SOURCE_UNCHECKED));
    }

    #[test]
    fn an_empty_source_is_rejected_rather_than_imported_as_an_empty_query() {
        for blank in ["", "   "] {
            assert!(
                matches!(classify_source(blank), SourceKind::Empty),
                "'{blank}' should classify as empty"
            );
        }

        // The 0.3.0.dev0 schema refuses an empty source; blank passes it.
        let mut doc = sales_document();
        doc["datasets"][0]["source"] = json!("");
        let failure = run(&doc).expect_err("empty source");
        assert_eq!(failure.stage, ImportFailureStage::SchemaValidation);

        doc["datasets"][0]["source"] = json!("   ");
        let failure = run(&doc).expect_err("blank source");
        assert_eq!(failure.stage, ImportFailureStage::SemanticValidation);
        assert!(failure
            .diagnostics
            .iter()
            .any(|d| d.code == codes::SOURCE_NOT_IMPORTABLE));
    }

    #[test]
    fn a_structured_table_source_keeps_each_name_part_whole() {
        // (identifier, schema_name, table_name); a part may hold `.` or a space
        let cases: [(Value, Option<&str>, &str); 4] = [
            (json!(["orders"]), None, "orders"),
            (json!(["sales.eu", "My Orders"]), Some("sales.eu"), "My Orders"),
            (json!(["analytics", "public", "orders"]), Some("public"), "orders"),
            (json!(["ANALYTICS", "public", "orders.v2"]), Some("public"), "orders.v2"),
        ];
        for (identifier, schema, table) in cases {
            let mut doc = sales_document();
            doc["datasets"][0]["source"] = json!({"kind": "table", "identifier": identifier});
            let success = run_ok(&doc);
            let content = &success.files[0].content;
            assert!(
                content.contains(&format!("table_name = \"{table}\"")),
                "{identifier}: {content}"
            );
            match schema {
                Some(schema) => assert!(content.contains(&format!("schema_name = \"{schema}\"")), "{content}"),
                None => assert!(!content.contains("schema_name"), "{content}"),
            }
        }
    }

    #[test]
    fn a_structured_table_source_is_checked_and_refused_like_a_string_one() {
        let mut doc = sales_document();
        doc["datasets"][0]["source"] = json!({"kind": "table", "identifier": ["other_db", "public", "orders"]});
        let failure = run(&doc).expect_err("database mismatch");
        assert_eq!(failure.stage, ImportFailureStage::DatabaseMismatch);

        doc["datasets"][0]["source"] = json!({"kind": "table", "identifier": ["a", "b", "c", "d"]});
        let failure = run(&doc).expect_err("four parts");
        assert_eq!(failure.stage, ImportFailureStage::SemanticValidation);
        assert!(failure
            .diagnostics
            .iter()
            .any(|d| d.code == codes::SOURCE_NOT_IMPORTABLE));

        // an unknown project database is a warning, as for a string source
        doc["datasets"][0]["source"] = json!({"kind": "table", "identifier": ["other_db", "public", "orders"]});
        let opts = ImportOptions {
            database: None,
            platform: "snowflake".into(),
            existing_files: Vec::new(),
        };
        let success = import(&serde_json::to_vec(&doc).unwrap(), &opts).unwrap();
        assert!(success.diagnostics.iter().any(|d| d.code == codes::DATABASE_UNVERIFIED));

        // a usable csl ref exempts the source; an unusable one falls back to it
        for (block, refused) in [("orders", false), ("", true)] {
            doc["datasets"][0]["source"] = json!({"kind": "table", "identifier": ["a", "b", "c", "d"]});
            doc["datasets"][0]["nonportable_extensions"] = json!([{
                "vendor_name": "COGINITI",
                "data": {"v": 1, "csl": {"package": "pkg/analytics", "block": block}}
            }]);
            let outcome = run(&doc);
            assert_eq!(outcome.is_err(), refused, "block '{block}'");
            if let Err(failure) = outcome {
                assert!(failure
                    .diagnostics
                    .iter()
                    .any(|d| d.code == codes::SOURCE_NOT_IMPORTABLE));
            }
        }
        doc["datasets"][0]
            .as_object_mut()
            .unwrap()
            .remove("nonportable_extensions");

        // the schema knows only `table`, and needs a non-empty identifier
        for source in [
            json!({"kind": "view", "identifier": ["orders"]}),
            json!({"kind": "table", "identifier": []}),
            json!({"kind": "table", "identifier": "orders"}),
            json!({"identifier": ["orders"]}),
        ] {
            doc["datasets"][0]["source"] = source.clone();
            let failure = run(&doc).expect_err("schema violation");
            assert_eq!(failure.stage, ImportFailureStage::SchemaValidation, "{source}");
        }
    }

    #[test]
    fn a_stored_join_type_decides_the_host_by_its_meaning_not_its_spelling() {
        for spelling in ["one_to_many", "one-to-many", "ONE_TO_MANY", "onetomany"] {
            let mut doc = sales_document();
            doc["relationships"][0]["nonportable_extensions"] = json!([{
                "vendor_name": "COGINITI",
                "data": {"v": 1, "join_type": spelling},
            }]);

            let success = run_ok(&doc);

            let customers = success
                .files
                .iter()
                .find(|f| f.relative_path == "customers.smdl")
                .unwrap_or_else(|| panic!("{spelling}: the one side should host the relationship"));
            assert!(
                customers.content.contains("type = \"one_to_many\""),
                "{spelling}: {}",
                customers.content
            );
        }
    }

    #[test]
    fn a_restored_original_name_that_is_not_an_identifier_falls_back() {
        let mut doc = sales_document();
        doc["metrics"][0]["nonportable_extensions"] = json!([{
            "vendor_name": "COGINITI",
            "data": {"v": 1, "original_name": "gross margin"},
        }]);

        let success = run_ok(&doc);

        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION && d.message.contains("gross margin")));
        assert!(
            !success.files.iter().any(|f| f.content.contains("gross margin")),
            "the bad name must not reach the generated smdl"
        );
    }

    #[test]
    fn source_shapes() {
        let cases = [
            ("orders", None, None, "orders"),
            ("public.orders", None, Some("public"), "orders"),
            ("analytics.public.orders", Some("analytics"), Some("public"), "orders"),
            // BigQuery project ids contain hyphens.
            (
                "my-project.dataset.orders",
                Some("my-project"),
                Some("dataset"),
                "orders",
            ),
        ];
        for (source, database, schema, table) in cases {
            match classify_source(source) {
                SourceKind::Table {
                    database: d,
                    schema: s,
                    table: t,
                } => {
                    assert_eq!(d.as_deref(), database, "source: {source}");
                    assert_eq!(s.as_deref(), schema, "source: {source}");
                    assert_eq!(t, table, "source: {source}");
                }
                other => panic!("'{source}' should classify as a table, got {other:?}"),
            }
        }
        for query in ["SELECT 1", "a.b.c.d", "table with space", "SELECT", "with"] {
            assert!(
                matches!(classify_source(query), SourceKind::Query(_)),
                "'{query}' should classify as a query"
            );
        }
    }

    #[test]
    fn expression_dialect_fallback_chain() {
        // (platform, dialects on offer, chosen expression)
        let cases: [(&str, &[&str], Option<&str>); 13] = [
            (
                "snowflake",
                &["SNOWFLAKE", "ANSI_SQL", "OSSIE_SQL_2026"],
                Some("SNOWFLAKE"),
            ),
            ("snowflake", &["OSSIE_SQL_2026", "ANSI_SQL"], Some("ANSI_SQL")),
            // an OSSIE_SQL_2026 entry is opaque: only the `sql` key is portable
            ("snowflake", &["OSSIE_SQL_2026"], None),
            ("postgres", &["OSSIE_SQL_2026", "BIGQUERY"], None),
            ("postgres", &["BIGQUERY"], None),
            // dialects this importer never reads still deserialize
            ("postgres", &["SIGMA", "THOUGHTSPOT", "DAX", "HOLISTICS_AQL"], None),
            ("postgres", &["DAX", "OSSIE_SQL_2026"], None),
            ("bigquery", &["HOLISTICS_AQL", "BIGQUERY"], Some("BIGQUERY")),
            // every platform with a token prefers it, an alias through its platform
            ("oracle", &["ANSI_SQL", "ORACLE"], Some("ORACLE")),
            ("ms azure sql database", &["ANSI_SQL", "MSSQL"], Some("MSSQL")),
            ("db2 warehouse", &["DB2"], Some("DB2")),
            ("postgres", &["REDSHIFT", "ANSI_SQL"], Some("ANSI_SQL")),
            ("datafusion", &["POSTGRES", "ANSI_SQL"], Some("ANSI_SQL")),
        ];
        for (platform, dialects, expected) in cases {
            let expression: Expression = serde_json::from_value(json!({
                "nonportable_dialects": dialects
                    .iter()
                    .map(|dialect| json!({"dialect": dialect, "expression": dialect}))
                    .collect::<Vec<_>>()
            }))
            .unwrap();
            let options = ImportOptions {
                platform: platform.to_string(),
                ..options()
            };
            assert_eq!(
                select_expression(&expression, &options),
                expected,
                "{platform} over {dialects:?}"
            );
        }
    }

    #[test]
    fn the_portable_sql_ranks_after_ansi_sql_and_its_dialect_entry_is_opaque() {
        // (platform, `sql`, dialects on offer, chosen expression)
        type Case<'a> = (&'a str, Option<&'a str>, &'a [&'a str], Option<&'a str>);
        let cases: [Case; 6] = [
            (
                "snowflake",
                Some("portable"),
                &["SNOWFLAKE", "ANSI_SQL"],
                Some("SNOWFLAKE"),
            ),
            ("postgres", Some("portable"), &["ANSI_SQL"], Some("ANSI_SQL")),
            ("postgres", Some("portable"), &["OSSIE_SQL_2026"], Some("portable")),
            ("postgres", Some("portable"), &[], Some("portable")),
            ("postgres", None, &["ACME_EXPRESSION"], None),
            ("postgres", None, &["OSSIE_SQL_2026"], None),
        ];
        for (platform, sql, dialects, expected) in cases {
            let mut expression = json!({
                "nonportable_dialects": dialects
                    .iter()
                    .map(|dialect| json!({"dialect": dialect, "expression": dialect}))
                    .collect::<Vec<_>>()
            });
            if let Some(sql) = sql {
                expression["sql"] = json!(sql);
            }
            let expression: Expression = serde_json::from_value(expression).unwrap();
            let options = ImportOptions {
                platform: platform.to_string(),
                ..options()
            };
            assert_eq!(
                select_expression(&expression, &options),
                expected,
                "{platform} over {sql:?} and {dialects:?}"
            );
        }
    }

    #[test]
    fn a_0_2_0_document_is_refused_with_a_way_out() {
        let mut doc = sales_document();
        doc["version"] = json!("0.2.0.dev0");

        let failure = run(&doc).expect_err("0.2.0.dev0 was never released");

        assert_eq!(failure.stage, ImportFailureStage::SchemaValidation);
        assert_eq!(failure.diagnostics.len(), 1);
        assert_eq!(failure.diagnostics[0].code, codes::UNSUPPORTED_VERSION);
        assert!(
            failure.failure_reason.contains("export the layer again"),
            "{}",
            failure.failure_reason
        );
    }

    #[test]
    fn a_0_3_0_document_rejects_the_legacy_spelling() {
        let mut doc = sales_document();
        legacy_spelling(&mut doc);

        let failure = run(&doc).expect_err("0.3.0 renamed the keys");

        assert_eq!(failure.stage, ImportFailureStage::SchemaValidation);
        assert!(failure.diagnostics.iter().all(|d| d.code == codes::SCHEMA_VIOLATION));
    }

    #[test]
    fn cardinality_decides_the_host_and_the_keyed_side() {
        // (cardinality, hosting file, join type)
        for (cardinality, host, join_type) in [
            (None, "orders.smdl", "many_to_one"),
            (Some("ManyToOne"), "orders.smdl", "many_to_one"),
            (Some("OneToOne"), "orders.smdl", "one_to_one"),
            (Some("OneToMany"), "customers.smdl", "many_to_one"),
        ] {
            let mut doc = sales_document();
            if let Some(cardinality) = cardinality {
                doc["relationships"][0]["cardinality"] = json!(cardinality);
            }
            if cardinality == Some("OneToMany") {
                // `orders` holds the one side: join on its key.
                doc["relationships"][0]["from_columns"] = json!(["order_id"]);
                doc["relationships"][0]["to_columns"] = json!(["id"]);
            }

            let success = run_ok(&doc);

            let file = success.files.iter().find(|f| f.relative_path == host).unwrap();
            assert!(
                file.content.contains(&format!("type = \"{join_type}\"")),
                "{cardinality:?}: {}",
                file.content
            );
            assert!(
                !success
                    .diagnostics
                    .iter()
                    .any(|d| d.code == codes::RELATIONSHIP_TARGET_NOT_KEY),
                "{cardinality:?}: {:?}",
                success.diagnostics
            );
        }
    }

    #[test]
    fn a_one_to_many_relationship_checks_the_key_of_its_from_side() {
        let mut doc = sales_document();
        doc["relationships"][0]["cardinality"] = json!("OneToMany");

        let success = run_ok(&doc);

        let diagnostic = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::RELATIONSHIP_TARGET_NOT_KEY)
            .expect("customer_id is not the key of orders");
        assert!(diagnostic.message.contains("'orders'"), "{}", diagnostic.message);
    }

    /// `sales_document` with one metric on `orders`, whose `amount` field is
    /// the source column `amount` and `order_date` the column `order_date`.
    fn with_orders_metric(sql: &str) -> Value {
        let mut doc = sales_document();
        doc["datasets"][0]["fields"][1]["expression"] = json!({"sql": "ordered_at"});
        doc["datasets"][0]["metrics"] = json!([{"name": "m", "expression": {"sql": sql}, "datatype": "Decimal"}]);
        doc
    }

    #[test]
    fn a_dataset_scoped_metric_becomes_a_measure_of_its_dataset() {
        // (metric SQL, the measure's lines)
        let cases = [
            ("SUM(amount)", ["aggregation_type = \"sum\"", "expr = \"amount\""]),
            // the dimension `order_date` reads `ordered_at`: no shadow
            (
                "MAX(source.ordered_at)",
                ["aggregation_type = \"max\"", "expr = \"ordered_at\""],
            ),
            // the dimension `amount` reads `amount`: the same value
            (
                "SUM(source.amount)",
                ["aggregation_type = \"sum\"", "expr = \"amount\""],
            ),
            // an unquoted qualifier resolves without regard to case too
            (
                "SUM(SOURCE.amount)",
                ["aggregation_type = \"sum\"", "expr = \"amount\""],
            ),
            ("COUNT(*)", ["aggregation_type = \"count\"", "expr = \"1\""]),
            (
                "COUNT(DISTINCT customer_id)",
                ["aggregation_type = \"count_distinct\"", "expr = \"customer_id\""],
            ),
            // field names resolve without regard to case
            ("SUM(Amount)", ["aggregation_type = \"sum\"", "expr = \"amount\""]),
        ];
        for (sql, lines) in cases {
            let success = run_ok(&with_orders_metric(sql));

            assert_eq!(
                success.counts.skipped_metric_count, 0,
                "{sql}: {:?}",
                success.diagnostics
            );
            let block = orders_measure_m(&success);
            for line in lines {
                assert!(block.contains(line), "{sql}: {block}");
            }
        }
    }

    #[test]
    fn a_dataset_scoped_ratio_imports_as_a_derived_measure_on_its_dataset() {
        let success = run_ok(&with_orders_metric("SUM(amount) / COUNT(*)"));

        assert_eq!(success.counts.skipped_metric_count, 0, "{:?}", success.diagnostics);
        let block = orders_measure_m(&success);
        assert!(!block.contains("aggregation_type"), "{block}");
        assert!(success.diagnostics.iter().any(|d| d.code == codes::METRIC_DECOMPOSED));
    }

    #[test]
    fn a_dataset_scoped_metric_that_leaves_its_dataset_is_skipped() {
        // (metric SQL, the reason)
        let cases = [
            ("SUM(customers.id)", "'customers.id' is outside the dataset"),
            ("SUM(ghost)", "'ghost' is not a field of the dataset"),
            // a quoted name matches its case exactly
            ("SUM(\"Amount\")", "'Amount' is not a field of the dataset"),
            ("SUM(source.order_date)", "source column 'order_date' is shadowed"),
            ("AGG(source.revenue)", "AGG() evaluates a measure of the source"),
        ];
        for (sql, reason) in cases {
            let success = run_ok(&with_orders_metric(sql));

            assert_eq!(success.counts.skipped_metric_count, 1, "{sql}");
            let diagnostic = success
                .diagnostics
                .iter()
                .find(|d| d.code == codes::METRIC_NOT_IMPORTABLE)
                .unwrap_or_else(|| panic!("{sql}: {:?}", success.diagnostics));
            assert!(diagnostic.message.contains(reason), "{sql}: {}", diagnostic.message);
            assert_eq!(diagnostic.dataset.as_deref(), Some("orders"));
            assert_eq!(diagnostic.item.as_deref(), Some("m"));
        }
    }

    #[test]
    fn a_quoted_source_column_is_the_field_that_reads_it_quoted() {
        let mut doc = with_orders_metric("MAX(source.\"order_id\")");
        doc["datasets"][0]["fields"][0]["expression"] = json!({"sql": "\"order_id\""});

        let success = run_ok(&doc);

        assert_eq!(success.counts.skipped_metric_count, 0, "{:?}", success.diagnostics);
    }

    #[test]
    fn a_dataset_scoped_filter_is_qualified_like_the_aggregate() {
        // Snowflake's parser has no FILTER clause; PostgreSQL's has.
        let postgres = ImportOptions {
            platform: "postgres".into(),
            ..options()
        };
        let run = |sql: &str| import(&serde_json::to_vec(&with_orders_metric(sql)).unwrap(), &postgres).unwrap();

        let block = orders_measure_m(&run("SUM(amount) FILTER (WHERE source.ordered_at > '2020-01-01')"));
        assert!(block.contains("filter = \"ordered_at > '2020-01-01'\""), "{block}");

        let outside = run("SUM(amount) FILTER (WHERE customers.id > 0)");
        assert!(outside
            .diagnostics
            .iter()
            .any(|d| d.code == codes::METRIC_NOT_IMPORTABLE && d.message.contains("'customers.id' is outside")));
    }

    #[test]
    fn a_dataset_scoped_metric_over_a_skipped_field_is_skipped() {
        let mut doc = with_orders_metric("SUM(amount)");
        doc["datasets"][0]["fields"][3]["expression"] =
            json!({"nonportable_dialects": [{"dialect": "DAX", "expression": "x"}]});

        let success = run_ok(&doc);

        assert!(success.diagnostics.iter().any(
            |d| d.code == codes::METRIC_NOT_IMPORTABLE && d.message.contains("'amount' was skipped during import")
        ));
    }

    #[test]
    fn a_dataset_scoped_metric_shares_the_namespace_of_its_fields() {
        for name in ["amount", "Amount"] {
            let mut doc = with_orders_metric("SUM(amount)");
            doc["datasets"][0]["metrics"][0]["name"] = json!(name);

            let failure = run(&doc).expect_err("a metric named like a field");

            assert_eq!(failure.diagnostics[0].code, codes::DUPLICATE_NAME, "{name}");
            assert_eq!(failure.failing_dataset.as_deref(), Some("orders"), "{name}");
        }
    }

    #[test]
    fn a_dataset_scoped_metric_ignores_a_stashed_entity_of_another_dataset() {
        let mut doc = with_orders_metric("SUM(amount)");
        doc["datasets"][0]["metrics"][0]["nonportable_extensions"] =
            json!([{"vendor_name": "COGINITI", "data": {"v": 1, "entity": "customers"}}]);

        let success = run_ok(&doc);

        assert!(orders_measure_m(&success).contains("expr = \"amount\""));
        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION && d.message.contains("'customers'")));
    }

    #[test]
    fn a_field_in_a_dialect_this_importer_does_not_read_is_skipped() {
        let dax_only = json!({
            "name": "dax_field",
            "expression": {"nonportable_dialects": [{"dialect": "DAX", "expression": "SUM(Orders[Amount])"}]}
        });
        let doc = document(
            json!([{
                "name": "orders",
                "source": "analytics.public.orders",
                "fields": [dax_only, ansi_field("amount", "amount")]
            }]),
            json!([]),
            json!([]),
        );
        let success = run_ok(&doc);
        assert_eq!(success.counts.skipped_field_count, 1);
        let skipped = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::DIALECT_UNAVAILABLE)
            .expect("the DAX field is reported");
        assert_eq!(skipped.item.as_deref(), Some("dax_field"));
        assert!(skipped.message.contains("no `sql` key"), "{}", skipped.message);
    }

    #[test]
    fn a_document_with_display_names_and_extended_metadata_is_accepted() {
        let mut field = ansi_field("amount", "amount");
        field["display_name"] = json!("Amount");
        field["extended_metadata"] = json!({
            "default_aggregation": "sum",
            "hidden": true,
            "group_labels": ["Revenue"]
        });
        let doc = document(
            json!([{"name": "orders", "source": "analytics.public.orders", "fields": [field]}]),
            json!([]),
            json!([{
                "name": "revenue",
                "expression": {"sql": "SUM(orders.amount)"},
                "display_name": "Revenue",
                "extended_metadata": {"desired_direction": "higher_is_better", "group_labels": ["Revenue"]}
            }]),
        );
        let success = run_ok(&doc);
        assert_eq!(success.counts.skipped_field_count, 0);

        let mut wrong_kind = doc.clone();
        wrong_kind["metrics"][0]["extended_metadata"] = json!({"default_aggregation": "sum"});
        let failure = run(&wrong_kind).expect_err("default_aggregation is a field property");
        assert!(failure.diagnostics.iter().all(|d| d.code == codes::SCHEMA_VIOLATION));
    }

    #[test]
    fn a_0_3_0_document_that_wraps_its_model_is_rejected() {
        let mut model = sales_document();
        model.as_object_mut().unwrap().remove("version");
        let doc = json!({"version": "0.3.0.dev0", "semantic_model": [model]});

        let failure = run(&doc).expect_err("wrapped model");

        assert_eq!(failure.stage, ImportFailureStage::SchemaValidation);
        assert_eq!(failure.diagnostics.len(), 1);
        assert_eq!(failure.diagnostics[0].code, codes::WRAPPED_SEMANTIC_MODEL);
        assert!(
            failure.diagnostics[0].message.contains("document root"),
            "{}",
            failure.diagnostics[0].message
        );
    }

    #[test]
    fn field_without_usable_dialect_cascades() {
        let mdx_only = json!({
            "name": "mdx_field",
            "expression": {"nonportable_dialects": [{"dialect": "MDX", "expression": "[Measures].[X]"}]}
        });
        let doc = document(
            json!([
                {
                    "name": "orders",
                    "source": "analytics.public.orders",
                    "primary_key": ["mdx_field"],
                    "fields": [mdx_only, ansi_field("amount", "amount")]
                },
                {
                    "name": "customers",
                    "source": "analytics.public.customers",
                    "fields": [ansi_field("id", "id")]
                }
            ]),
            json!([{
                "name": "orders_to_customers",
                "from": "orders",
                "to": "customers",
                "from_columns": ["mdx_field"],
                "to_columns": ["id"]
            }]),
            json!([]),
        );
        let success = run_ok(&doc);
        assert_eq!(success.counts.skipped_field_count, 1);
        assert_eq!(success.counts.skipped_relationship_count, 1);
        assert_eq!(success.counts.relation_count, 0);
        assert!(!success.files[0].content.contains("primary_key"));
        let codes_seen: Vec<&str> = success.diagnostics.iter().map(|d| d.code).collect();
        assert!(codes_seen.contains(&codes::DIALECT_UNAVAILABLE));
        assert!(codes_seen.contains(&codes::PRIMARY_KEY_COLUMN_DROPPED));
        assert!(codes_seen.contains(&codes::RELATIONSHIP_EXCLUDED));
    }

    #[test]
    fn composite_relationship_builds_conjunction() {
        let doc = document(
            json!([
                {
                    "name": "order_lines",
                    "source": "analytics.public.order_lines",
                    "fields": [ansi_field("product_id", "product_id"), ansi_field("variant_id", "variant_id")]
                },
                {
                    "name": "products",
                    "source": "analytics.public.products",
                    "fields": [ansi_field("id", "id"), ansi_field("variant_id", "variant_id")]
                }
            ]),
            json!([{
                "name": "lines_to_products",
                "from": "order_lines",
                "to": "products",
                "from_columns": ["product_id", "variant_id"],
                "to_columns": ["id", "variant_id"]
            }]),
            json!([]),
        );
        let success = run_ok(&doc);
        assert!(success.files[0]
            .content
            .contains("order_lines.product_id = products.id AND order_lines.variant_id = products.variant_id"));
    }

    #[test]
    fn metric_parsing_cases() {
        let datasets: HashSet<String> = ["orders".to_string(), "customers".to_string()].into();
        let ok_cases = [
            ("SUM(orders.amount)", "orders", "sum", "amount"),
            (
                "COUNT(DISTINCT orders.customer_id)",
                "orders",
                "count_distinct",
                "customer_id",
            ),
            ("MEDIAN(orders.amount)", "orders", "median", "amount"),
            ("SUM(orders.price * orders.qty)", "orders", "sum", "price * qty"),
            (
                "SUM(COALESCE(orders.amount, 0))",
                "orders",
                "sum",
                "COALESCE(amount, 0)",
            ),
            ("avg(orders.amount)", "orders", "avg", "amount"),
        ];
        for (expr, dataset, aggregation, inner) in ok_cases {
            let parsed = parse_single_aggregate(expr, &datasets, &HashMap::new(), None, &GenericDialect {})
                .unwrap_or_else(|e| panic!("{expr}: {e}"));
            assert_eq!(parsed.dataset, dataset, "{expr}");
            assert_eq!(parsed.aggregation_type, aggregation, "{expr}");
            assert_eq!(parsed.inner_expr, inner, "{expr}");
            assert_eq!(parsed.filter, None, "{expr}");
        }
        let err_cases = [
            (
                "SUM(orders.amount) / COUNT(DISTINCT customers.id)",
                "not a single aggregate",
            ),
            ("SUM(orders.amount + customers.id)", "spans multiple datasets"),
            ("COUNT(*)", "ambiguous"),
            ("SUM(amount)", "not qualified"),
            ("SUM(unknown.amount)", "does not reference a dataset"),
            ("SUM(*)", "only supported with COUNT"),
            ("COUNT(unknown.*)", "does not reference a dataset"),
            ("SUM(MAX(orders.amount))", "nested aggregate"),
            ("orders.amount", "not a single aggregate"),
            ("SUM(DISTINCT orders.amount)", "DISTINCT is only supported with COUNT"),
            ("not valid sql (", "does not parse"),
            // clauses that would silently change the number are rejected, not dropped
            (
                "SUM(orders.amount) OVER (PARTITION BY orders.customer_id)",
                "window clause (OVER) has no smdl form",
            ),
            ("COUNT(orders.id) OVER ()", "window clause (OVER) has no smdl form"),
            (
                "PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY orders.amount)",
                "not a supported aggregate",
            ),
            ("MAX(orders.amount) IGNORE NULLS", "IGNORE NULLS has no smdl form"),
            ("MAX(orders.amount) RESPECT NULLS", "RESPECT NULLS has no smdl form"),
            (
                "SUM(orders.amount) FILTER (WHERE customers.active)",
                "FILTER (WHERE ...) references dataset 'customers', but the aggregate is over 'orders'",
            ),
            (
                "SUM(orders.amount) FILTER (WHERE MAX(orders.id) > 1)",
                "in FILTER (WHERE ...): nested aggregate",
            ),
            (
                "SUM(orders.amount) FILTER (WHERE status = 'x')",
                "in FILTER (WHERE ...): column reference 'status' is not qualified",
            ),
        ];
        for (expr, reason) in err_cases {
            let error = parse_single_aggregate(expr, &datasets, &HashMap::new(), None, &GenericDialect {})
                .err()
                .unwrap_or_else(|| panic!("{expr} should be rejected"));
            assert!(error.contains(reason), "{expr}: {error}");
        }
    }

    #[test]
    fn filter_clause_parses_into_the_measure_filter() {
        let datasets: HashSet<String> = ["orders".to_string(), "customers".to_string()].into();
        let cases = [
            (
                "SUM(orders.amount) FILTER (WHERE orders.status = 'closed')",
                "orders",
                "sum",
                "amount",
                "status = 'closed'",
            ),
            (
                "COUNT(DISTINCT orders.customer_id) FILTER (WHERE orders.amount > 0 AND orders.status <> 'void')",
                "orders",
                "count_distinct",
                "customer_id",
                "amount > 0 AND status <> 'void'",
            ),
            (
                "COUNT(orders.*) FILTER (WHERE orders.paid)",
                "orders",
                "count",
                "1",
                "paid",
            ),
        ];
        for (expr, dataset, aggregation, inner, filter) in cases {
            let parsed = parse_single_aggregate(expr, &datasets, &HashMap::new(), None, &GenericDialect {})
                .unwrap_or_else(|e| panic!("{expr}: {e}"));
            assert_eq!(parsed.dataset, dataset, "{expr}");
            assert_eq!(parsed.aggregation_type, aggregation, "{expr}");
            assert_eq!(parsed.inner_expr, inner, "{expr}");
            assert_eq!(parsed.filter.as_deref(), Some(filter), "{expr}");
        }
        // a single-dataset model anchors a bare predicate too
        let only: HashSet<String> = ["orders".to_string()].into();
        let parsed = parse_single_aggregate(
            "COUNT(*) FILTER (WHERE status = 'closed')",
            &only,
            &HashMap::new(),
            Some("orders"),
            &GenericDialect {},
        )
        .unwrap();
        assert_eq!(parsed.inner_expr, "1");
        assert_eq!(parsed.filter.as_deref(), Some("status = 'closed'"));
    }

    #[test]
    fn platform_dialect_parses_platform_specific_metric_syntax() {
        // A SNOWFLAKE-dialect metric with a `::` cast inside the aggregate:
        // parsed with the platform's own dialect, not the generic one.
        let doc = document(
            json!([{
                "name": "orders",
                "source": "analytics.public.orders",
                "fields": [ansi_field("amount", "amount")]
            }]),
            json!([]),
            json!([{
                "name": "total_double",
                "expression": {"nonportable_dialects": [
                    {"dialect": "SNOWFLAKE", "expression": "SUM(orders.amount::DOUBLE)"}
                ]}
            }]),
        );
        let success = run_ok(&doc);
        assert_eq!(success.counts.measure_count, 1);
        assert!(success.files[0].content.contains("amount::DOUBLE"));
    }

    fn orders_dataset() -> Value {
        json!([{
            "name": "orders",
            "source": "analytics.public.orders",
            "fields": [ansi_field("amount", "amount"), ansi_field("id", "id")]
        }])
    }

    fn ansi_metric(name: &str, expression: &str) -> Value {
        json!({
            "name": name,
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": expression}]},
            "datatype": "Decimal"
        })
    }

    fn with_coginiti(mut metric: Value, payload: &str) -> Value {
        metric["nonportable_extensions"] = json!([{"vendor_name": "COGINITI", "data": payload_object(payload)}]);
        metric
    }

    fn measure_block(content: &str, name: &str) -> String {
        let header = format!("measure \"{name}\" {{");
        let start = content
            .find(&header)
            .unwrap_or_else(|| panic!("no measure '{name}' in:\n{content}"));
        let end = content[start..].find("\n  }").unwrap() + start;
        content[start..end].to_string()
    }

    #[test]
    fn derived_expr_restores_the_derived_measure_instead_of_its_expansion() {
        let doc = document(
            orders_dataset(),
            json!([]),
            json!([
                ansi_metric("revenue", "SUM(orders.amount)"),
                ansi_metric("order_count", "COUNT(orders.id)"),
                with_coginiti(
                    ansi_metric("aov", "SUM(orders.amount) / NULLIF(COUNT(orders.id), 0)"),
                    r#"{"v":1,"derived_expr":"revenue / NULLIF(order_count, 0)","entity":"orders"}"#,
                ),
            ]),
        );

        let success = run_ok(&doc);

        assert_eq!(success.counts.measure_count, 3);
        assert_eq!(success.counts.skipped_metric_count, 0);
        assert!(!success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION));
        let block = measure_block(&success.files[0].content, "aov");
        assert!(block.contains("expr = \"revenue / NULLIF(order_count, 0)\""), "{block}");
        assert!(!block.contains("aggregation_type"), "{block}");
        assert!(block.contains("type = \"decimal\""), "{block}");
    }

    #[test]
    fn an_unusable_cumulative_stash_is_reported_and_the_window_metric_is_skipped() {
        let window = "SUM(SUM(orders.amount)) OVER (PARTITION BY DATE_TRUNC('month', orders.order_date) \
                      ORDER BY orders.order_date ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)";
        let mut order_date = ansi_field("order_date", "order_date");
        order_date["datatype"] = json!("Date");
        let datasets = json!([{
            "name": "orders",
            "source": "analytics.public.orders",
            "fields": [ansi_field("amount", "amount"), ansi_field("id", "id"), order_date]
        }]);
        let cases = [
            (
                r#"{"base":"ghost","grain_to_date":"month","time_dimension":"order_date"}"#,
                "base measure 'ghost' is not a measure of entity 'orders'",
            ),
            (
                r#"{"base":"avg_amount","grain_to_date":"month","time_dimension":"order_date"}"#,
                "base measure 'avg_amount' does not use sum or count",
            ),
            (
                r#"{"base":"last_revenue","grain_to_date":"month","time_dimension":"order_date"}"#,
                "base measure 'last_revenue' is non-additive",
            ),
            (
                r#"{"base":"revenue","grain_to_date":"month","time_dimension":"shipped"}"#,
                "time dimension 'shipped' is not a dimension of entity 'orders'",
            ),
            (
                r#"{"base":"revenue","grain_to_date":"month","time_dimension":"id"}"#,
                "time dimension 'id' is not a date or datetime",
            ),
            (
                r#"{"base":"revenue","window":"3 days","grain_to_date":"month","time_dimension":"order_date"}"#,
                "exactly one of window and grain_to_date must be set",
            ),
            (
                r#"{"base":"revenue","window":"3 fortnights","time_dimension":"order_date"}"#,
                "window unit must be day, week, month, quarter, or year",
            ),
            (
                r#"{"base":"revenue","grain_to_date":"decade","time_dimension":"order_date"}"#,
                "grain_to_date",
            ),
        ];
        for (cumulative, reason) in cases {
            let doc = document(
                datasets.clone(),
                json!([]),
                json!([
                    with_coginiti(
                        ansi_metric("revenue_mtd", window),
                        &format!(r#"{{"v":1,"cumulative":{cumulative},"entity":"orders"}}"#),
                    ),
                    ansi_metric("revenue", "SUM(orders.amount)"),
                    ansi_metric("avg_amount", "AVG(orders.amount)"),
                    with_coginiti(
                        ansi_metric("last_revenue", "SUM(orders.amount)"),
                        r#"{"v":1,"non_additive":{"dimension":"order_date","window_choice":"last"},"entity":"orders"}"#,
                    ),
                ]),
            );

            let success = run_ok(&doc);

            let warning = success
                .diagnostics
                .iter()
                .find(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION)
                .unwrap_or_else(|| panic!("stash not reported for {cumulative}"));
            assert!(warning.message.contains(reason), "{cumulative}: {}", warning.message);
            assert!(
                success
                    .diagnostics
                    .iter()
                    .any(|d| d.code == codes::METRIC_NOT_IMPORTABLE && d.item.as_deref() == Some("revenue_mtd")),
                "{cumulative}: {:#?}",
                success.diagnostics
            );
            assert_eq!(success.counts.skipped_metric_count, 1, "{cumulative}");
            assert_eq!(success.counts.measure_count, 3, "{cumulative}");
        }
    }

    #[test]
    fn an_unusable_non_additive_stash_is_reported_and_the_plain_aggregate_imported() {
        let mut balance_date = ansi_field("balance_date", "balance_date");
        balance_date["datatype"] = json!("Date");
        let datasets = json!([{
            "name": "accounts",
            "source": "analytics.public.account_balances",
            "fields": [ansi_field("balance", "balance"), ansi_field("account_id", "account_id"), balance_date]
        }]);
        let cases = [
            (
                r#"{"dimension":"ghost","window_choice":"last"}"#,
                "dimension 'ghost' is not a dimension of entity 'accounts'",
            ),
            (
                r#"{"dimension":"account_id","window_choice":"last"}"#,
                "dimension 'account_id' is not a date or datetime",
            ),
            (
                r#"{"dimension":"balance_date","window_choice":"latest"}"#,
                "window_choice must be first or last",
            ),
            (
                r#"{"dimension":"balance_date","window_choice":"last","window_groupings":["ghost"]}"#,
                "window_groupings 'ghost' is not a dimension of entity 'accounts'",
            ),
            (
                r#"{"dimension":"balance_date","window_choice":"last","window_groupings":["balance_date"]}"#,
                "window_groupings cannot include the dimension 'balance_date'",
            ),
            (
                r#"{"dimension":"balance_date","window_choice":"last","window_groupings":["account_id","account_id"]}"#,
                "window_groupings lists 'account_id' twice",
            ),
        ];
        for (non_additive, reason) in cases {
            let doc = document(
                datasets.clone(),
                json!([]),
                json!([with_coginiti(
                    ansi_metric("ending_balance", "SUM(accounts.balance)"),
                    &format!(r#"{{"v":1,"non_additive":{non_additive},"entity":"accounts"}}"#),
                )]),
            );

            let success = run_ok(&doc);

            let warning = success
                .diagnostics
                .iter()
                .find(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION)
                .unwrap_or_else(|| panic!("stash not reported for {non_additive}"));
            assert!(warning.message.contains(reason), "{non_additive}: {}", warning.message);
            assert_eq!(success.counts.measure_count, 1, "{non_additive}");
            let block = measure_block(&success.files[0].content, "ending_balance");
            assert!(block.contains("aggregation_type = \"sum\""), "{non_additive}: {block}");
            assert!(!block.contains("non_additive"), "{non_additive}: {block}");
        }
    }

    #[test]
    fn a_non_additive_stash_restores_the_block_with_its_choice_in_lowercase() {
        let mut balance_date = ansi_field("balance_date", "balance_date");
        balance_date["datatype"] = json!("Date");
        let doc = document(
            json!([{
                "name": "accounts",
                "source": "analytics.public.account_balances",
                "fields": [ansi_field("balance", "balance"), ansi_field("account_id", "account_id"), balance_date]
            }]),
            json!([]),
            json!([with_coginiti(
                ansi_metric("ending_balance", "SUM(accounts.balance)"),
                r#"{"v":1,"non_additive":{"dimension":"balance_date","window_choice":"Last","window_groupings":["account_id"]},"entity":"accounts"}"#,
            )]),
        );

        let success = run_ok(&doc);

        assert!(!success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION));
        let block = measure_block(&success.files[0].content, "ending_balance");
        assert!(block.contains("window_choice = \"last\""), "{block}");
        // hcl-rs writes one array item per line.
        let groupings = block.split("window_groupings = [").nth(1).map(str::trim_start);
        assert!(
            groupings.is_some_and(|rest| rest.starts_with("\"account_id\"")),
            "{block}"
        );
    }

    #[test]
    fn derived_expr_naming_an_unknown_entity_is_ignored_and_the_aggregate_path_runs() {
        let doc = document(
            orders_dataset(),
            json!([]),
            json!([with_coginiti(
                ansi_metric("revenue", "SUM(orders.amount)"),
                r#"{"v":1,"derived_expr":"x / 2","entity":"ghost"}"#,
            )]),
        );

        let success = run_ok(&doc);

        let warning = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION)
            .expect("stash reported");
        assert!(
            warning.message.contains("entity 'ghost' is not a dataset"),
            "{}",
            warning.message
        );
        // the metric itself is a plain aggregate, so it still imports
        assert_eq!(success.counts.measure_count, 1);
        assert!(measure_block(&success.files[0].content, "revenue").contains("aggregation_type = \"sum\""));
    }

    #[test]
    fn derived_expr_without_an_entity_falls_back_to_the_metric_sql() {
        let doc = document(
            orders_dataset(),
            json!([]),
            json!([with_coginiti(
                ansi_metric("aov", "SUM(orders.amount) / COUNT(orders.id)"),
                r#"{"v":1,"derived_expr":"revenue / order_count"}"#,
            )]),
        );

        let success = run_ok(&doc);

        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION && d.message.contains("no entity is named")));
        // the metric's own SQL then imports the way a foreign ratio does:
        // two hidden leaves and a derived measure, not the stashed formula
        assert!(decomposed(&success, "aov").contains("over 2 hidden measures"));
        let orders = success.files.iter().find(|f| f.relative_path == "orders.smdl").unwrap();
        let block = measure_block(&orders.content, "aov");
        assert!(block.contains("expr = \"aov_sum / aov_count\""), "{block}");
        assert_eq!(success.counts.measure_count, 3);
        assert_eq!(success.counts.skipped_metric_count, 0);
    }

    #[test]
    fn derived_expr_referencing_a_dataset_outside_the_model_is_ignored() {
        let doc = document(
            orders_dataset(),
            json!([]),
            json!([with_coginiti(
                ansi_metric("per_customer", "SUM(orders.amount) / COUNT(customers.id)"),
                r#"{"v":1,"derived_expr":"revenue / customers.customer_count","entity":"orders"}"#,
            )]),
        );

        let success = run_ok(&doc);

        let warning = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION)
            .expect("stash reported");
        assert!(warning.message.contains("dataset 'customers'"), "{}", warning.message);
        assert_eq!(success.counts.measure_count, 0);
    }

    #[test]
    fn restored_derived_measure_colliding_with_a_field_is_skipped() {
        let doc = document(
            orders_dataset(),
            json!([]),
            json!([with_coginiti(
                ansi_metric("amount", "SUM(orders.amount) / COUNT(orders.id)"),
                r#"{"v":1,"derived_expr":"revenue / order_count","entity":"orders"}"#,
            )]),
        );

        let success = run_ok(&doc);

        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::METRIC_NAME_COLLISION));
        assert_eq!(success.counts.skipped_metric_count, 1);
        assert_eq!(success.counts.measure_count, 0);
    }

    #[test]
    fn field_expr_restores_the_authored_field_unless_it_names_a_skipped_field() {
        // (the field `net`, whether field_expr is restored)
        let cases = [
            (ansi_field("net", "amount - discount"), true),
            (ansi_field("net", "SUM(amount)"), false),
        ];
        for (net, restored) in cases {
            let doc = document(
                json!([{
                    "name": "orders",
                    "source": "analytics.public.orders",
                    "fields": [
                        net,
                        with_coginiti(ansi_field("gross_net", "(amount - discount) * 1.2"), r#"{"v":1,"field_expr":"net * 1.2"}"#)
                    ]
                }]),
                json!([]),
                json!([]),
            );

            let success = run_ok(&doc);

            let orders = success.files.iter().find(|f| f.relative_path == "orders.smdl").unwrap();
            let expected = match restored {
                true => "expr = \"net * 1.2\"",
                false => "expr = \"(amount - discount) * 1.2\"",
            };
            assert!(orders.content.contains(expected), "{}", orders.content);
            let ignored = success.diagnostics.iter().any(|d| {
                d.code == codes::MALFORMED_COGINITI_EXTENSION && d.message.contains("'net', which was skipped")
            });
            assert_eq!(ignored, !restored, "{:?}", success.diagnostics);
        }
    }

    #[test]
    fn metric_name_collision_is_skipped() {
        let doc = document(
            json!([{
                "name": "orders",
                "source": "analytics.public.orders",
                "fields": [ansi_field("amount", "amount")]
            }]),
            json!([]),
            json!([{
                "name": "amount",
                "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": "SUM(orders.amount)"}]}
            }]),
        );
        let success = run_ok(&doc);
        assert_eq!(success.counts.skipped_metric_count, 1);
        assert_eq!(success.counts.measure_count, 0);
        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::METRIC_NAME_COLLISION));
    }

    fn with_join_expr(mut doc: Value, join_expr: &str) -> Value {
        doc["relationships"][0]["nonportable_extensions"] = json!([{
            "vendor_name": "COGINITI",
            "data": {"v": 1, "join_expr": join_expr}
        }]);
        doc
    }

    /// The `expr` of the first relationship block in the generated `orders.smdl`.
    fn orders_expr(success: &ImportSuccess) -> String {
        let file = success.files.iter().find(|f| f.relative_path == "orders.smdl").unwrap();
        let line = file
            .content
            .lines()
            .skip_while(|l| !l.trim_start().starts_with("relationship "))
            .find(|l| l.trim().starts_with("expr = "))
            .unwrap();
        line.trim().trim_start_matches("expr = ").trim_matches('"').to_string()
    }

    #[test]
    fn valid_join_expr_is_restored_verbatim() {
        let doc = with_join_expr(
            sales_document(),
            "orders.customer_id = customers.id AND orders.amount > 100",
        );

        let success = run_ok(&doc);

        assert_eq!(
            orders_expr(&success),
            "orders.customer_id = customers.id AND orders.amount > 100"
        );
        assert!(!success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION));
    }

    #[test]
    fn join_expr_naming_an_unknown_column_falls_back_to_the_equality_join() {
        let doc = with_join_expr(sales_document(), "orders.ghost = customers.id");

        let success = run_ok(&doc);

        assert_eq!(orders_expr(&success), "orders.customer_id = customers.id");
        let diagnostic = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION)
            .expect("fallback warning");
        assert_eq!(diagnostic.item.as_deref(), Some("orders_to_customers"));
        assert!(diagnostic.message.contains("'orders.ghost' does not exist"));
    }

    #[test]
    fn join_expr_referencing_a_third_entity_falls_back_to_the_equality_join() {
        let doc = with_join_expr(
            sales_document(),
            "orders.customer_id = customers.id AND elsewhere.x = 1",
        );

        let success = run_ok(&doc);

        assert_eq!(orders_expr(&success), "orders.customer_id = customers.id");
        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION
                && d.message.contains("does not reference the relationship's entities")));
    }

    #[test]
    fn a_field_expression_that_is_not_sql_is_skipped() {
        let mut doc = sales_document();
        doc["datasets"][0]["fields"][3] = ansi_field("segment", "{FIXED [customer] : SUM([amount])}");

        let success = run_ok(&doc);

        assert_eq!(success.counts.skipped_field_count, 1);
        let skipped = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::FIELD_NOT_IMPORTABLE && d.item.as_deref() == Some("segment"))
            .expect("skip warning");
        assert!(skipped.message.contains("does not parse as SQL"), "{}", skipped.message);
        assert!(
            !success.files.iter().any(|f| f.content.contains("FIXED")),
            "the unparseable expression must not reach the file"
        );
    }

    #[test]
    fn a_field_that_is_an_aggregate_is_skipped() {
        // A field is a row-level expression; an aggregate belongs in a metric.
        let mut doc = sales_document();
        doc["datasets"][0]["fields"][3] = ansi_field("total", "SUM(amount)");

        let success = run_ok(&doc);

        assert_eq!(success.counts.skipped_field_count, 1);
        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::FIELD_NOT_IMPORTABLE && d.message.contains("is an aggregate")));
    }

    #[test]
    fn a_quoted_physical_source_stays_a_table_reference() {
        // It is not a query, and it must stay subject to the database check.
        match classify_source("\"analytics\".\"public\".\"orders\"") {
            SourceKind::Table {
                database,
                schema,
                table,
            } => {
                assert_eq!(database.as_deref(), Some("analytics"));
                assert_eq!(schema.as_deref(), Some("public"));
                assert_eq!(table, "orders");
            }
            other => panic!("expected a table reference, got {other:?}"),
        }
        assert!(matches!(classify_source("`public`.`orders`"), SourceKind::Table { .. }));
    }

    #[test]
    fn a_malformed_csl_ref_degrades_to_the_document_source() {
        let cases = [
            (
                "{\"v\":1,\"csl\":{\"package\":\" \",\"block\":\"orders\"}}",
                "both be set",
            ),
            (
                "{\"v\":1,\"csl\":{\"package\":\" pkg \",\"block\":\"orders\"}}",
                "padded with whitespace",
            ),
        ];
        for (payload, expected) in cases {
            let mut doc = sales_document();
            doc["datasets"][0]["nonportable_extensions"] =
                json!([{"vendor_name": "COGINITI", "data": payload_object(payload)}]);

            let success = run_ok(&doc);

            let warning = success
                .diagnostics
                .iter()
                .find(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION)
                .unwrap_or_else(|| panic!("{payload}: expected the fallback warning"));
            assert!(warning.message.contains(expected), "{}", warning.message);
            let orders = success
                .files
                .iter()
                .find(|f| f.relative_path == "orders.smdl")
                .expect("orders file");
            assert!(orders.content.contains("table_name = \"orders\""), "{}", orders.content);
            assert!(!orders.content.contains("csl_package"), "{}", orders.content);
        }
    }

    #[test]
    fn a_well_formed_csl_ref_still_wins_over_the_source() {
        let mut doc = sales_document();
        doc["datasets"][0]["nonportable_extensions"] =
            json!([{"vendor_name": "COGINITI", "data": {"v": 1, "csl": {"package": "pkg", "block": "orders"}}}]);

        let success = run_ok(&doc);

        let orders = success
            .files
            .iter()
            .find(|f| f.relative_path == "orders.smdl")
            .expect("orders file");
        assert!(orders.content.contains("csl_package = \"pkg\""), "{}", orders.content);
    }

    #[test]
    fn a_join_expr_the_smdl_loader_would_misread_falls_back() {
        let doc = with_join_expr(
            sales_document(),
            "orders.order_id = 1 AND orders.customer_id = customers.id",
        );

        let success = run_ok(&doc);

        assert_eq!(orders_expr(&success), "orders.customer_id = customers.id");
        let warning = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION)
            .expect("fallback warning");
        assert!(warning.message.contains("join target"), "{}", warning.message);
    }

    #[test]
    fn a_join_expr_with_a_leading_equality_is_still_restored() {
        let doc = with_join_expr(
            sales_document(),
            "orders.customer_id = customers.id AND orders.amount > 0",
        );

        let success = run_ok(&doc);

        assert_eq!(
            orders_expr(&success),
            "orders.customer_id = customers.id AND orders.amount > 0"
        );
    }

    #[test]
    fn a_placeholder_stem_also_dodges_the_leaf_names() {
        assert_eq!(
            unique_stem("__ossie_leaf_", "SUM(a) / COUNT(b) __ossie_leaf_1_"),
            "__ossie_leaf__"
        );
    }

    #[test]
    fn unparseable_join_expr_falls_back_to_the_equality_join() {
        let doc = with_join_expr(sales_document(), "AND AND");

        let success = run_ok(&doc);

        assert_eq!(orders_expr(&success), "orders.customer_id = customers.id");
        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION && d.message.contains("does not parse")));
    }

    #[test]
    fn dataset_name_with_a_colon_is_rejected_as_invalid() {
        let mut doc = sales_document();
        doc["datasets"][0]["name"] = json!("C:orders");

        let failure = run(&doc).expect_err("invalid name");

        assert_eq!(failure.stage, ImportFailureStage::SemanticValidation);
        assert_eq!(failure.failing_dataset.as_deref(), Some("C:orders"));
        assert!(failure.diagnostics.iter().any(|d| d.code == codes::INVALID_NAME));
    }

    /// ~400 bytes of nested anchors that expand to 9^9 scalars unbounded.
    fn alias_bomb() -> String {
        let mut yaml = String::from("a: &a [x, x, x, x, x, x, x, x, x]\n");
        for (level, previous) in ["b", "c", "d", "e", "f", "g", "h", "i"]
            .into_iter()
            .zip("abcdefgh".chars())
        {
            let reference = format!("*{previous}");
            let items = std::iter::repeat_n(reference.as_str(), 9)
                .collect::<Vec<_>>()
                .join(", ");
            yaml.push_str(&format!("{level}: &{level} [{items}]\n"));
        }
        yaml
    }

    #[test]
    fn a_document_whose_aliases_multiply_content_is_rejected() {
        let bomb = alias_bomb();
        assert!(bomb.len() < 1024, "the bomb should be tiny: {} bytes", bomb.len());

        let failure = import(bomb.as_bytes(), &options()).expect_err("alias bomb");

        assert_eq!(failure.stage, ImportFailureStage::YamlParse);
        assert!(failure.diagnostics.iter().any(|d| d.code == codes::YAML_PARSE_ERROR));
    }

    #[test]
    fn modest_alias_reuse_still_parses() {
        // The limit scales with the input, so modest reuse survives it.
        let yaml = "version: '0.3.0.dev0'\nshared: &s {a: 1}\nx: *s\ny: *s\nz: *s\n";

        let failure = import(yaml.as_bytes(), &options()).expect_err("not a valid model");

        assert_eq!(failure.stage, ImportFailureStage::SchemaValidation);
    }

    #[test]
    fn a_repeated_mapping_key_is_rejected() {
        let yaml = "version: '0.3.0.dev0'\nversion: '0.1.1'\n";

        let failure = import(yaml.as_bytes(), &options()).expect_err("duplicate key");

        assert_eq!(failure.stage, ImportFailureStage::YamlParse);
    }

    #[test]
    fn names_unusable_as_files_on_some_platform_are_rejected() {
        let cases = [
            ("orders?", "not allowed in file names"),
            ("orders*", "not allowed in file names"),
            ("<orders>", "not allowed in file names"),
            ("orders|returns", "not allowed in file names"),
            ("\"orders\"", "not allowed in file names"),
            ("orders.", "ends with a dot or a space"),
            ("orders ", "ends with a dot or a space"),
            ("CON", "reserved device name"),
            ("nul", "reserved device name"),
            ("com1.old", "reserved device name"),
            ("lpt9", "reserved device name"),
        ];
        for (name, expected) in cases {
            let reason = invalid_name_reason(name).unwrap_or_else(|| panic!("'{name}' should be rejected"));
            assert!(reason.contains(expected), "'{name}': {reason}");
        }
        // The file gate only; `invalid_identifier_reason` refuses these.
        for name in ["orders", "console", "com10", "order.items", "Sales 2024", "aux_data"] {
            assert_eq!(invalid_name_reason(name), None, "'{name}' should pass the file gate");
        }
    }

    #[test]
    fn names_that_are_not_sql_identifiers_are_rejected() {
        let cases = [
            ("Sales 2024", "letters, digits and underscores"),
            ("order.items", "letters, digits and underscores"),
            ("order-items", "letters, digits and underscores"),
            ("2024_sales", "start with a letter or an underscore"),
            ("", "name is empty"),
        ];
        for (name, expected) in cases {
            let reason = invalid_identifier_reason(name).unwrap_or_else(|| panic!("'{name}' should be rejected"));
            assert!(reason.contains(expected), "'{name}': {reason}");
        }
        for name in ["orders", "_private", "order_items_2024", "Sales2024"] {
            assert_eq!(invalid_identifier_reason(name), None, "'{name}' should be accepted");
        }
    }

    #[test]
    fn a_flood_of_schema_violations_is_capped() {
        let datasets: Vec<Value> = (0..schema::MAX_VIOLATIONS + 50)
            .map(|index| json!({"name": format!("dataset_{index}")}))
            .collect();
        let doc = json!({
            "version": "0.3.0.dev0",
            "name": "sales",
            "datasets": datasets,
        });

        let failure = run(&doc).expect_err("schema violations");

        assert_eq!(failure.stage, ImportFailureStage::SchemaValidation);
        assert_eq!(failure.diagnostics.len(), schema::MAX_VIOLATIONS);
        assert!(
            failure
                .failure_reason
                .contains(&format!("first {} violations reported", schema::MAX_VIOLATIONS)),
            "{}",
            failure.failure_reason
        );
    }

    #[test]
    fn a_dataset_name_that_is_not_an_identifier_is_rejected() {
        let mut doc = sales_document();
        doc["datasets"][0]["name"] = json!("Sales 2024");

        let failure = run(&doc).expect_err("non-identifier dataset name");

        assert_eq!(failure.stage, ImportFailureStage::SemanticValidation);
        assert_eq!(failure.failing_dataset.as_deref(), Some("Sales 2024"));
        assert!(failure.diagnostics.iter().any(|d| d.code == codes::INVALID_NAME));
    }

    #[test]
    fn a_field_name_that_is_not_an_identifier_is_rejected() {
        let mut doc = sales_document();
        doc["datasets"][0]["fields"][0]["name"] = json!("unit price");

        let failure = run(&doc).expect_err("non-identifier field name");

        assert_eq!(failure.stage, ImportFailureStage::SemanticValidation);
        assert!(
            failure.failure_reason.contains("unit price"),
            "{}",
            failure.failure_reason
        );
    }

    #[test]
    fn a_metric_name_that_is_not_an_identifier_is_rejected() {
        let mut doc = sales_document();
        doc["metrics"][0]["name"] = json!("total sales");

        let failure = run(&doc).expect_err("non-identifier metric name");

        assert_eq!(failure.stage, ImportFailureStage::SemanticValidation);
        assert!(
            failure.failure_reason.contains("total sales"),
            "{}",
            failure.failure_reason
        );
    }

    #[test]
    fn dataset_names_differing_only_by_case_collide() {
        let mut doc = sales_document();
        doc["datasets"][1]["name"] = json!("Orders");
        doc["relationships"] = json!([]);
        doc["metrics"] = json!([]);

        let failure = run(&doc).expect_err("case-insensitive collision");

        assert!(failure.diagnostics.iter().any(|d| d.code == codes::DUPLICATE_NAME));
        assert!(failure.failure_reason.contains("case-insensitive"));
    }

    #[test]
    fn model_name_is_checked_in_a_single_model_document() {
        // The name is unused while the document holds one model, but it must
        // not become legal or illegal according to how many siblings it has.
        let mut doc = sales_document();
        doc["name"] = json!("C:sales");

        let failure = run(&doc).expect_err("invalid model name");

        assert_eq!(failure.stage, ImportFailureStage::SemanticValidation);
        assert!(failure.diagnostics.iter().any(|d| d.code == codes::INVALID_NAME));
        assert!(failure.failure_reason.contains("C:sales"), "{}", failure.failure_reason);
    }

    #[test]
    fn a_valid_single_model_name_still_imports() {
        let success = run_ok(&sales_document());

        assert!(!success.files.is_empty());
        assert!(!success.diagnostics.iter().any(|d| d.code == codes::INVALID_NAME));
    }

    #[test]
    fn count_star_anchors_to_the_only_dataset() {
        let doc = json!({
            "version": "0.3.0.dev0",
            "name": "sales",
            "datasets": [{"name": "orders", "source": "public.orders", "fields": [ansi_field("order_id", "order_id")]}],
            "metrics": [{
                "name": "order_count",
                "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": "COUNT(*)"}]}
            }]
        });

        let success = run_ok(&doc);

        assert_eq!(success.counts.measure_count, 1);
        assert!(success.files[0].content.contains("measure \"order_count\""));
        assert!(success.files[0].content.contains("expr = \"1\""));
        assert!(success.files[0].content.contains("aggregation_type = \"count\""));
    }

    #[test]
    fn count_star_in_a_multi_dataset_model_is_skipped_as_ambiguous() {
        let mut doc = sales_document();
        doc["metrics"] = json!([{
            "name": "row_count",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": "COUNT(*)"}]}
        }]);

        let success = run_ok(&doc);

        assert_eq!(success.counts.measure_count, 0);
        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::METRIC_NOT_IMPORTABLE && d.message.contains("ambiguous")));
    }

    #[test]
    fn qualified_count_star_anchors_to_the_named_dataset() {
        let mut doc = sales_document();
        doc["metrics"] = json!([{
            "name": "order_count",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": "COUNT(orders.*)"}]}
        }]);

        let success = run_ok(&doc);

        assert_eq!(success.counts.measure_count, 1);
        let orders = success.files.iter().find(|f| f.relative_path == "orders.smdl").unwrap();
        assert!(orders.content.contains("measure \"order_count\""));
        assert!(orders.content.contains("expr = \"1\""));
    }

    #[test]
    fn stash_referencing_another_dataset_falls_back_to_the_folded_expression() {
        let mut doc = sales_document();
        doc["metrics"] = json!([{
            "name": "closed_total",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL",
                "expression": "SUM(CASE WHEN orders.status = 'x' THEN orders.amount END)"}]},
            "nonportable_extensions": [{
                "vendor_name": "COGINITI",
                "data": {"v": 1, "filter": "status = 'x'", "measure_expr": "customers.id"}
            }]
        }]);

        let success = run_ok(&doc);

        let orders = success.files.iter().find(|f| f.relative_path == "orders.smdl").unwrap();
        assert!(orders.content.contains("CASE WHEN"));
        // the foreign stash must not become the measure expression
        assert!(!orders.content.contains("expr = \"customers.id\""));
        assert!(!orders.content.contains("filter = "));
        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION && d.message.contains("folded")));
    }

    /// `FILTER (WHERE ...)` is Postgres syntax; the shared helper imports on
    /// Snowflake, where the clause does not parse and the metric is skipped.
    fn run_on_postgres(document: &Value) -> ImportSuccess {
        let options = ImportOptions {
            platform: "postgres".into(),
            ..options()
        };
        import(&serde_json::to_vec(document).unwrap(), &options)
            .unwrap_or_else(|failure| panic!("expected success, got: {}", failure.failure_reason))
    }

    fn composite(expr: &str, datasets: &[&str], single: Option<&str>) -> Result<CompositeMetric, String> {
        let names: HashSet<String> = datasets.iter().map(|d| d.to_string()).collect();
        match parse_metric(expr, "m", &names, &HashMap::new(), single, None, &GenericDialect {}) {
            Ok(MetricShape::Composite(composite)) => Ok(composite),
            Ok(MetricShape::Single(parsed)) => panic!("{expr}: parsed as a single aggregate: {parsed:?}"),
            Err(reason) => Err(reason),
        }
    }

    #[test]
    fn composite_metric_parsing_cases() {
        struct Case {
            expr: &'static str,
            formula: &'static str,
            leaves: Vec<(&'static str, &'static str, &'static str, Option<&'static str>)>,
        }
        let cases = [
            Case {
                expr: "SUM(orders.amount) / NULLIF(COUNT(DISTINCT orders.customer_id), 0)",
                formula: "__ossie_leaf_0__ / NULLIF(__ossie_leaf_1__, 0)",
                leaves: vec![
                    ("orders", "sum", "amount", None),
                    ("orders", "count_distinct", "customer_id", None),
                ],
            },
            Case {
                expr: "SUM(orders.amount) / COUNT(DISTINCT customers.id)",
                formula: "__ossie_leaf_0__ / __ossie_leaf_1__",
                leaves: vec![
                    ("orders", "sum", "amount", None),
                    ("customers", "count_distinct", "id", None),
                ],
            },
            // the same call twice is one leaf
            Case {
                expr: "SUM(orders.a) / (SUM(orders.a) + SUM(orders.b))",
                formula: "__ossie_leaf_0__ / (__ossie_leaf_0__ + __ossie_leaf_1__)",
                leaves: vec![("orders", "sum", "a", None), ("orders", "sum", "b", None)],
            },
            // scalar functions, literals and a FILTER on a leaf pass through
            Case {
                expr:
                    "ROUND(100.0 * SUM(orders.amount) FILTER (WHERE orders.status = 'closed') / SUM(orders.amount), 2)",
                formula: "ROUND(100.0 * __ossie_leaf_0__ / __ossie_leaf_1__, 2)",
                leaves: vec![
                    ("orders", "sum", "amount", Some("status = 'closed'")),
                    ("orders", "sum", "amount", None),
                ],
            },
            Case {
                expr: "COUNT(orders.*) - COUNT(DISTINCT orders.customer_id)",
                formula: "__ossie_leaf_0__ - __ossie_leaf_1__",
                leaves: vec![
                    ("orders", "count", "1", None),
                    ("orders", "count_distinct", "customer_id", None),
                ],
            },
        ];
        for case in cases {
            let parsed =
                composite(case.expr, &["orders", "customers"], None).unwrap_or_else(|e| panic!("{}: {e}", case.expr));
            assert_eq!(parsed.formula, case.formula, "{}", case.expr);
            let leaves: Vec<_> = parsed
                .leaves
                .iter()
                .map(|leaf| {
                    (
                        leaf.parsed.dataset.as_str(),
                        leaf.parsed.aggregation_type,
                        leaf.parsed.inner_expr.as_str(),
                        leaf.parsed.filter.as_deref(),
                    )
                })
                .collect();
            assert_eq!(leaves, case.leaves, "{}", case.expr);
        }

        let err_cases = [
            (
                "SUM(orders.amount) / orders.quantity",
                "column reference 'orders.quantity' is outside an aggregate",
            ),
            (
                "SUM(orders.amount) / quantity",
                "column reference 'quantity' is outside an aggregate",
            ),
            ("STDDEV(orders.amount)", "'STDDEV' is not a supported aggregate"),
            ("1 + 1", "aggregates nothing"),
            ("SUM(MAX(orders.amount)) / 2", "nested aggregate"),
            ("SUM(orders.amount) / COUNT(*)", "COUNT(*) is ambiguous"),
            ("SUM(orders.amount) / SUM(unknown.x)", "does not reference a dataset"),
            (
                "SUM(orders.amount) / ROW_NUMBER() OVER ()",
                "window clause (OVER) on 'ROW_NUMBER'",
            ),
            (
                "SUM(orders.amount) / (SUM(orders.b) OVER ())",
                "window clause (OVER) has no smdl form",
            ),
        ];
        for (expr, reason) in err_cases {
            let error = composite(expr, &["orders", "customers"], None)
                .err()
                .unwrap_or_else(|| panic!("{expr} should be rejected"));
            assert!(error.contains(reason), "{expr}: {error}");
        }

        // a single-dataset model anchors bare columns inside the leaves
        let parsed = composite("SUM(amount) / COUNT(*)", &["orders"], Some("orders")).unwrap();
        assert_eq!(parsed.formula, "__ossie_leaf_0__ / __ossie_leaf_1__");
        assert!(parsed.leaves.iter().all(|leaf| leaf.parsed.dataset == "orders"));
    }

    #[test]
    fn filter_clause_imports_as_a_filtered_measure() {
        let mut doc = sales_document();
        doc["metrics"] = json!([{
            "name": "closed_total",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL",
                "expression": "SUM(orders.amount) FILTER (WHERE orders.status = 'closed')"}]}
        }]);

        let success = run_on_postgres(&doc);

        let orders = success.files.iter().find(|f| f.relative_path == "orders.smdl").unwrap();
        let block = measure_block(&orders.content, "closed_total");
        assert!(block.contains("aggregation_type = \"sum\""), "{block}");
        assert!(block.contains("expr = \"amount\""), "{block}");
        assert!(block.contains("filter = \"status = 'closed'\""), "{block}");
        assert_eq!(success.counts.skipped_metric_count, 0);
        assert!(!success
            .diagnostics
            .iter()
            .any(|d| d.item.as_deref() == Some("closed_total")));
    }

    #[test]
    fn filter_clause_conjoins_with_a_stashed_filter() {
        // the exporter never writes FILTER, so this is a hand-edited file:
        // both predicates narrow the same rows and both must survive
        let mut doc = sales_document();
        doc["metrics"] = json!([{
            "name": "closed_total",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL",
                "expression": "SUM(CASE WHEN orders.status = 'closed' THEN orders.amount END) FILTER (WHERE orders.amount > 0)"}]},
            "nonportable_extensions": [{
                "vendor_name": "COGINITI",
                "data": {"v": 1, "filter": "status = 'closed'", "measure_expr": "amount"}
            }]
        }]);

        let success = run_on_postgres(&doc);

        let orders = success.files.iter().find(|f| f.relative_path == "orders.smdl").unwrap();
        let block = measure_block(&orders.content, "closed_total");
        assert!(block.contains("expr = \"amount\""), "{block}");
        assert!(
            block.contains("filter = \"(status = 'closed') AND (amount > 0)\""),
            "{block}"
        );
    }

    fn decomposed(success: &ImportSuccess, item: &str) -> String {
        success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::METRIC_DECOMPOSED && d.item.as_deref() == Some(item))
            .map(|d| {
                assert_eq!(d.severity, Severity::Info);
                d.message.clone()
            })
            .unwrap_or_else(|| panic!("no metric_decomposed for '{item}':\n{:#?}", success.diagnostics))
    }

    #[test]
    fn single_dataset_ratio_imports_as_hidden_leaves_and_a_derived_measure() {
        let mut doc = sales_document();
        doc["metrics"] = json!([{
            "name": "aov",
            "description": "Average order value",
            "datatype": "Decimal",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL",
                "expression": "SUM(orders.amount) / NULLIF(COUNT(DISTINCT orders.order_id), 0)"}]}
        }]);

        let success = run_ok(&doc);

        let orders = success.files.iter().find(|f| f.relative_path == "orders.smdl").unwrap();
        let top = measure_block(&orders.content, "aov");
        assert!(
            top.contains("expr = \"aov_sum / NULLIF(aov_count_distinct, 0)\""),
            "{top}"
        );
        assert!(!top.contains("aggregation_type"), "{top}");
        assert!(top.contains("type = \"decimal\""), "{top}");
        assert!(top.contains("description = \"Average order value\""), "{top}");
        let sum = measure_block(&orders.content, "aov_sum");
        assert!(sum.contains("aggregation_type = \"sum\""), "{sum}");
        assert!(sum.contains("expr = \"amount\""), "{sum}");
        assert!(sum.contains("hidden = true"), "{sum}");
        assert!(sum.contains("type = \"decimal\""), "{sum}");
        let count = measure_block(&orders.content, "aov_count_distinct");
        assert!(count.contains("aggregation_type = \"count_distinct\""), "{count}");
        assert!(count.contains("type = \"integer\""), "{count}");
        assert!(count.contains("hidden = true"), "{count}");
        assert_eq!(success.counts.skipped_metric_count, 0);
        assert_eq!(
            decomposed(&success, "aov"),
            "metric 'aov' was imported as a derived measure on 'orders' over 2 hidden measures: \
             orders.aov_sum, orders.aov_count_distinct"
        );
    }

    #[test]
    fn cross_dataset_ratio_imports_over_the_relationship() {
        // sales_document relates orders to customers
        let mut doc = sales_document();
        doc["metrics"] = json!([{
            "name": "revenue_per_customer",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL",
                "expression": "SUM(orders.amount) / COUNT(DISTINCT customers.customer_id)"}]}
        }]);

        let success = run_ok(&doc);

        let orders = success.files.iter().find(|f| f.relative_path == "orders.smdl").unwrap();
        let customers = success
            .files
            .iter()
            .find(|f| f.relative_path == "customers.smdl")
            .unwrap();
        let top = measure_block(&orders.content, "revenue_per_customer");
        assert!(
            top.contains("expr = \"revenue_per_customer_sum / customers.revenue_per_customer_count_distinct\""),
            "{top}"
        );
        assert!(measure_block(&orders.content, "revenue_per_customer_sum").contains("hidden = true"));
        let leaf = measure_block(&customers.content, "revenue_per_customer_count_distinct");
        assert!(leaf.contains("expr = \"customer_id\""), "{leaf}");
        assert!(leaf.contains("hidden = true"), "{leaf}");
        assert!(decomposed(&success, "revenue_per_customer").contains("on 'orders' over 2 hidden measures"));
    }

    #[test]
    fn cross_dataset_ratio_without_a_relationship_path_is_skipped() {
        let doc = document(
            json!([
                {"name": "orders", "source": "analytics.public.orders", "fields": [ansi_field("amount", "amount")]},
                {"name": "customers", "source": "analytics.public.customers", "fields": [ansi_field("id", "id")]}
            ]),
            json!([]),
            json!([{
                "name": "revenue_per_customer",
                "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL",
                    "expression": "SUM(orders.amount) / COUNT(DISTINCT customers.id)"}]}
            }]),
        );

        let success = run_ok(&doc);

        assert_eq!(success.counts.skipped_metric_count, 1);
        let skipped = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::METRIC_NOT_IMPORTABLE)
            .expect("skipped");
        assert!(
            skipped
                .message
                .contains("aggregates over 'orders' and 'customers', and the semantic model has no relationship path"),
            "{}",
            skipped.message
        );
        // no half-imported leaves
        assert!(success
            .files
            .iter()
            .all(|f| !f.content.contains("revenue_per_customer")));
    }

    #[test]
    fn cross_dataset_ratio_anchors_on_a_table_when_the_first_dataset_is_a_query() {
        let doc = document(
            json!([
                {"name": "daily", "source": "SELECT day, amount FROM t", "fields": [ansi_field("amount", "amount"), ansi_field("day", "day")]},
                {"name": "calendar", "source": "analytics.public.calendar", "fields": [ansi_field("day", "day")]}
            ]),
            json!([{"name": "daily_to_calendar", "from": "daily", "to": "calendar", "from_columns": ["day"], "to_columns": ["day"]}]),
            json!([{
                "name": "amount_per_day",
                "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL",
                    "expression": "SUM(daily.amount) / COUNT(DISTINCT calendar.day)"}]}
            }]),
        );

        let success = run_ok(&doc);

        let calendar = success
            .files
            .iter()
            .find(|f| f.relative_path == "calendar.smdl")
            .unwrap();
        let top = measure_block(&calendar.content, "amount_per_day");
        assert!(
            top.contains("expr = \"daily.amount_per_day_sum / amount_per_day_count_distinct\""),
            "{top}"
        );
        assert!(decomposed(&success, "amount_per_day").contains("on 'calendar'"));
    }

    #[test]
    fn leaf_names_step_past_existing_fields() {
        let mut doc = sales_document();
        doc["datasets"][0]["fields"]
            .as_array_mut()
            .unwrap()
            .push(ansi_field("ratio_sum", "amount"));
        doc["metrics"] = json!([{
            "name": "ratio",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL",
                "expression": "SUM(orders.amount) / SUM(orders.amount * 2)"}]}
        }]);

        let success = run_ok(&doc);

        let orders = success.files.iter().find(|f| f.relative_path == "orders.smdl").unwrap();
        let top = measure_block(&orders.content, "ratio");
        assert!(top.contains("expr = \"ratio_sum_2 / ratio_sum_3\""), "{top}");
        assert!(orders.content.contains("dimension \"ratio_sum\""));
    }

    #[test]
    fn composite_metric_colliding_with_a_field_is_skipped_whole() {
        let mut doc = sales_document();
        doc["metrics"] = json!([{
            "name": "amount",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL",
                "expression": "SUM(orders.amount) / COUNT(orders.order_id)"}]}
        }]);

        let success = run_ok(&doc);

        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::METRIC_NAME_COLLISION && d.item.as_deref() == Some("amount")));
        let orders = success.files.iter().find(|f| f.relative_path == "orders.smdl").unwrap();
        assert!(!orders.content.contains("amount_sum"), "{}", orders.content);
    }

    #[test]
    fn metrics_with_clauses_that_change_the_number_are_skipped_with_a_warning() {
        let cases = [
            (
                "running_revenue",
                "SUM(orders.amount) OVER (PARTITION BY orders.customer_id ORDER BY orders.id)",
                "window clause (OVER)",
            ),
            ("last_amount", "MAX(orders.amount) IGNORE NULLS", "IGNORE NULLS"),
            (
                "cross_filtered",
                "SUM(orders.amount) FILTER (WHERE customers.id > 0)",
                "references dataset 'customers'",
            ),
        ];
        for (name, expression, reason) in cases {
            let mut doc = sales_document();
            doc["metrics"] = json!([{
                "name": name,
                "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": expression}]}
            }]);

            let success = run_on_postgres(&doc);

            let orders = success.files.iter().find(|f| f.relative_path == "orders.smdl").unwrap();
            assert!(
                !orders.content.contains(&format!("measure \"{name}\"")),
                "{name} was imported:\n{}",
                orders.content
            );
            assert_eq!(success.counts.skipped_metric_count, 1, "{name}");
            let skipped = success
                .diagnostics
                .iter()
                .find(|d| d.code == codes::METRIC_NOT_IMPORTABLE && d.item.as_deref() == Some(name))
                .unwrap_or_else(|| panic!("{name}: no metric_not_importable diagnostic"));
            assert!(skipped.message.contains(reason), "{name}: {}", skipped.message);
        }
    }

    #[test]
    fn filter_clause_imports_on_a_postgres_compatible_platform() {
        // Redshift, Snowflake, BigQuery and T-SQL have no FILTER clause.
        let mut doc = sales_document();
        doc["metrics"] = json!([{
            "name": "closed_total",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL",
                "expression": "SUM(orders.amount) FILTER (WHERE orders.status = 'closed')"}]}
        }]);

        for platform in ["yellowbrick", "postgres"] {
            let options = ImportOptions {
                database: None,
                platform: platform.to_string(),
                existing_files: Vec::new(),
            };
            let success = import(serde_yaml_bw::to_string(&doc).unwrap().as_bytes(), &options)
                .unwrap_or_else(|failure| panic!("{platform}: {}", failure.failure_reason));
            assert_eq!(success.counts.skipped_metric_count, 0, "{platform}");
            assert_eq!(success.counts.measure_count, 1, "{platform}");
        }
    }

    #[test]
    fn filter_clause_on_a_platform_without_it_is_skipped_as_not_parsing() {
        let mut doc = sales_document();
        doc["metrics"] = json!([{
            "name": "closed_total",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL",
                "expression": "SUM(orders.amount) FILTER (WHERE orders.status = 'closed')"}]}
        }]);

        // the shared helper imports on Snowflake
        let success = run_ok(&doc);

        assert_eq!(success.counts.skipped_metric_count, 1);
        let skipped = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::METRIC_NOT_IMPORTABLE && d.item.as_deref() == Some("closed_total"))
            .expect("skipped");
        assert!(skipped.message.contains("does not parse"), "{}", skipped.message);
    }

    #[test]
    fn invalid_solo_filter_is_dropped_with_a_warning() {
        let mut doc = sales_document();
        doc["metrics"] = json!([{
            "name": "total",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": "SUM(orders.amount)"}]},
            "nonportable_extensions": [{
                "vendor_name": "COGINITI",
                "data": {"v": 1, "filter": "status ="}
            }]
        }]);

        let success = run_ok(&doc);

        let orders = success.files.iter().find(|f| f.relative_path == "orders.smdl").unwrap();
        assert!(orders.content.contains("expr = \"amount\""));
        assert!(!orders.content.contains("filter ="));
        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION && d.message.contains("filter is not valid")));
    }

    #[test]
    fn stale_measure_expr_falls_back_to_the_folded_expression() {
        let mut doc = sales_document();
        doc["metrics"] = json!([{
            "name": "closed_total",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL",
                "expression": "SUM(CASE WHEN orders.status = 'x' THEN orders.amount END)"}]},
            "nonportable_extensions": [{
                "vendor_name": "COGINITI",
                "data": {"v": 1, "filter": "status =", "measure_expr": "amount"}
            }]
        }]);

        let success = run_ok(&doc);

        assert_eq!(success.counts.measure_count, 1);
        let orders = success.files.iter().find(|f| f.relative_path == "orders.smdl").unwrap();
        assert!(orders.content.contains("CASE WHEN"));
        assert!(!orders.content.contains("filter ="));
        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION && d.message.contains("folded")));
    }

    fn with_stashed_metric(expression: &str, stash: &str) -> Value {
        let mut doc = sales_document();
        doc["metrics"] = json!([{
            "name": "m",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": expression}]},
            "nonportable_extensions": [{"vendor_name": "COGINITI", "data": payload_object(stash)}]
        }]);
        doc
    }

    /// The measure block `m` of the imported `orders.smdl`.
    fn orders_measure_m(success: &ImportSuccess) -> String {
        let orders = success.files.iter().find(|f| f.relative_path == "orders.smdl").unwrap();
        let start = orders
            .content
            .find("measure \"m\" {")
            .unwrap_or_else(|| panic!("no measure 'm' on orders:\n{}", orders.content));
        let end = orders.content[start..].find("\n  }").unwrap() + start;
        orders.content[start..end].to_string()
    }

    #[test]
    fn a_stashed_entity_anchors_a_metric_its_sql_cannot_anchor() {
        let cases = [
            (
                "COUNT(1)",
                r#"{"v":1,"entity":"orders"}"#,
                vec!["expr = \"1\"", "aggregation_type = \"count\""],
            ),
            (
                "SUM(CASE WHEN customers.email_normalized = 'x' THEN orders.amount ELSE 0 END)",
                r#"{"v":1,"entity":"orders"}"#,
                vec!["expr = \"CASE WHEN customers.email_normalized = 'x' THEN amount ELSE 0 END\""],
            ),
            (
                "SUM(CASE WHEN customers.email_normalized = 'x' THEN orders.amount END)",
                r#"{"v":1,"entity":"orders","filter":"customers.email_normalized = 'x'","measure_expr":"amount"}"#,
                vec![
                    "expr = \"amount\"",
                    "filter = \"customers.email_normalized = 'x'\"",
                    "aggregation_type = \"sum\"",
                ],
            ),
            (
                "COUNT(DISTINCT CASE WHEN customers.email_normalized = 'x' AND orders.amount > 0 THEN orders.customer_id END)",
                r#"{"v":1,"entity":"orders","filter":"customers.email_normalized = 'x' AND amount > 0","measure_expr":"customer_id"}"#,
                vec![
                    "expr = \"customer_id\"",
                    "filter = \"customers.email_normalized = 'x' AND amount > 0\"",
                    "aggregation_type = \"count_distinct\"",
                ],
            ),
        ];
        for (expression, stash, expected) in cases {
            let success = run_ok(&with_stashed_metric(expression, stash));

            assert_eq!(
                success.counts.skipped_metric_count, 0,
                "{expression}: {:?}",
                success.diagnostics
            );
            let block = orders_measure_m(&success);
            for line in expected {
                assert!(block.contains(line), "{expression}: missing {line}\n{block}");
            }
        }
    }

    #[test]
    fn an_unusable_filter_stash_imports_the_folded_expression() {
        let folded = "SUM(CASE WHEN customers.email_normalized = 'x' THEN orders.amount END)";
        for stash in [
            r#"{"v":1,"entity":"orders","filter":"suppliers.region = 'x'","measure_expr":"amount"}"#,
            r#"{"v":1,"entity":"orders","filter":"customers.email_normalized = 'x'","measure_expr":"customers.id"}"#,
        ] {
            let success = run_ok(&with_stashed_metric(folded, stash));

            assert_eq!(success.counts.skipped_metric_count, 0, "{stash}");
            let block = orders_measure_m(&success);
            assert!(
                block.contains("expr = \"CASE WHEN customers.email_normalized = 'x' THEN amount END\""),
                "{stash}: {block}"
            );
            assert!(!block.contains("filter ="), "{stash}: {block}");
            assert!(
                success
                    .diagnostics
                    .iter()
                    .any(|d| d.code == codes::MALFORMED_COGINITI_EXTENSION && d.message.contains("folded")),
                "{stash}: {:?}",
                success.diagnostics
            );
        }
    }

    #[test]
    fn a_stashed_entity_does_not_anchor_a_metric_it_cannot_join() {
        let mut unrelated = with_stashed_metric(
            "SUM(CASE WHEN suppliers.region = 'x' THEN orders.amount END)",
            r#"{"v":1,"entity":"orders"}"#,
        );
        unrelated["datasets"].as_array_mut().unwrap().push(
            json!({"name": "suppliers", "source": "public.suppliers", "fields": [ansi_field("region", "region")]}),
        );
        let unknown_entity = with_stashed_metric(
            "SUM(CASE WHEN customers.email_normalized = 'x' THEN orders.amount END)",
            r#"{"v":1,"entity":"suppliers"}"#,
        );
        let cases = [
            (unrelated, "no relationship path to it from 'orders'"),
            (unknown_entity, "spans multiple datasets"),
        ];
        for (doc, reason) in cases {
            let success = run_ok(&doc);

            assert_eq!(success.counts.skipped_metric_count, 1, "{reason}");
            assert!(
                success
                    .diagnostics
                    .iter()
                    .any(|d| d.code == codes::METRIC_NOT_IMPORTABLE && d.message.contains(reason)),
                "{reason}: {:?}",
                success.diagnostics
            );
        }
    }

    #[test]
    fn a_constant_metric_without_a_stashed_entity_stays_skipped() {
        for stash in [r#"{"v":1}"#, r#"{"v":1,"entity":"suppliers"}"#] {
            let success = run_ok(&with_stashed_metric("COUNT(1)", stash));

            assert_eq!(success.counts.skipped_metric_count, 1, "{stash}");
            assert!(success
                .diagnostics
                .iter()
                .any(|d| d.code == codes::METRIC_NOT_IMPORTABLE && d.message.contains("references no dataset")));
        }
    }

    #[test]
    fn bare_column_metric_anchors_to_the_only_dataset() {
        let doc = json!({
            "version": "0.3.0.dev0",
            "name": "sales",
            "datasets": [{"name": "orders", "source": "public.orders", "fields": [ansi_field("order_id", "order_id")]}],
            "metrics": [{
                "name": "total_revenue",
                "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": "SUM(o_totalprice)"}]}
            }]
        });

        let success = run_ok(&doc);

        assert_eq!(success.counts.measure_count, 1);
        assert!(success.files[0].content.contains("measure \"total_revenue\""));
        assert!(success.files[0].content.contains("expr = \"o_totalprice\""));
    }

    #[test]
    fn bare_column_metric_anchors_to_the_single_declaring_dataset() {
        let mut doc = sales_document();
        doc["metrics"] = json!([{
            "name": "total_amount",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": "SUM(amount)"}]}
        }]);

        let success = run_ok(&doc);

        assert_eq!(success.counts.measure_count, 1);
        let orders = success.files.iter().find(|f| f.relative_path == "orders.smdl").unwrap();
        assert!(orders.content.contains("measure \"total_amount\""));
    }

    #[test]
    fn ambiguous_bare_column_metric_is_skipped() {
        let mut doc = sales_document();
        doc["datasets"][1]["fields"]
            .as_array_mut()
            .unwrap()
            .push(ansi_field("amount", "amount"));
        doc["metrics"] = json!([{
            "name": "total_amount",
            "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": "SUM(amount)"}]}
        }]);

        let success = run_ok(&doc);

        assert_eq!(success.counts.measure_count, 0);
        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::METRIC_NOT_IMPORTABLE && d.message.contains("2 datasets declare")));
    }

    #[test]
    fn relationship_covering_the_target_primary_key_gets_no_key_warning() {
        let success = run_ok(&sales_document());

        assert!(!success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::RELATIONSHIP_TARGET_NOT_KEY));
    }

    #[test]
    fn relationship_missing_the_target_key_warns_but_imports() {
        let mut doc = sales_document();
        doc["relationships"][0]["to_columns"] = json!(["email_normalized"]);

        let success = run_ok(&doc);

        assert_eq!(success.counts.relation_count, 1);
        let diagnostic = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::RELATIONSHIP_TARGET_NOT_KEY)
            .expect("key-coverage warning");
        assert_eq!(diagnostic.severity, Severity::Warning);
        assert_eq!(diagnostic.item.as_deref(), Some("orders_to_customers"));
        assert!(diagnostic.message.contains("do not cover a key"));
    }

    #[test]
    fn relationship_to_dataset_without_declared_keys_warns() {
        let mut doc = sales_document();
        doc["datasets"][1].as_object_mut().unwrap().remove("primary_key");

        let success = run_ok(&doc);

        let diagnostic = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::RELATIONSHIP_TARGET_NOT_KEY)
            .expect("key-coverage warning");
        assert!(diagnostic.message.contains("declares no primary or unique key"));
    }

    #[test]
    fn relationships_to_one_dataset_without_declared_keys_share_one_warning() {
        let mut doc = sales_document();
        doc["datasets"][1].as_object_mut().unwrap().remove("primary_key");
        let mut second = doc["relationships"][0].clone();
        second["name"] = json!("buyer");
        doc["relationships"].as_array_mut().unwrap().push(second);

        let success = run_ok(&doc);

        let warnings: Vec<&Diagnostic> = success
            .diagnostics
            .iter()
            .filter(|d| d.code == codes::RELATIONSHIP_TARGET_NOT_KEY)
            .collect();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(warnings[0].dataset.as_deref(), Some("customers"));
        assert_eq!(warnings[0].item, None);
        assert!(
            warnings[0]
                .message
                .contains("relationships 'orders_to_customers', 'buyer' joining to it may fan out"),
            "{}",
            warnings[0].message
        );
    }

    #[test]
    fn relationship_with_extra_to_columns_beyond_the_key_gets_no_key_warning() {
        let mut doc = sales_document();
        doc["relationships"][0]["from_columns"] = json!(["customer_id", "order_id"]);
        doc["relationships"][0]["to_columns"] = json!(["id", "email_normalized"]);

        let success = run_ok(&doc);

        assert!(!success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::RELATIONSHIP_TARGET_NOT_KEY));
    }

    #[test]
    fn relationship_covering_a_composite_key_only_partially_warns() {
        let mut doc = sales_document();
        doc["datasets"][1]["primary_key"] = json!(["id", "email_normalized"]);

        let success = run_ok(&doc);

        let diagnostic = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::RELATIONSHIP_TARGET_NOT_KEY)
            .expect("key-coverage warning");
        assert!(diagnostic.message.contains("do not cover a key"));
    }

    #[test]
    fn relationship_covering_a_unique_key_gets_no_key_warning() {
        let mut doc = sales_document();
        doc["datasets"][1].as_object_mut().unwrap().remove("primary_key");
        doc["datasets"][1]["unique_keys"] = json!([["id"]]);

        let success = run_ok(&doc);

        assert!(!success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::RELATIONSHIP_TARGET_NOT_KEY));
    }

    #[test]
    fn invalid_dataset_name_fails_the_import() {
        let doc = document(
            json!([{"name": "or/ders", "source": "analytics.public.orders"}]),
            json!([]),
            json!([]),
        );
        let failure = run(&doc).unwrap_err();
        assert_eq!(failure.stage, ImportFailureStage::SemanticValidation);
    }

    #[test]
    fn unsupported_version_fails_with_schema_stage() {
        let doc = json!({"version": "0.3.0", "semantic_model": []});
        let failure = run(&doc).unwrap_err();
        assert_eq!(failure.stage, ImportFailureStage::SchemaValidation);
        assert!(failure.failure_reason.contains("0.3.0"));
    }

    #[test]
    fn coginiti_extensions_are_applied() {
        let mut hidden_field = ansi_field("internal_flag", "internal_flag");
        hidden_field["nonportable_extensions"] = json!([{"vendor_name": "COGINITI", "data": {"v": 1, "hidden": true}}]);
        let doc = json!({
            "version": "0.3.0.dev0",
            "name": "sales",
            "datasets": [
                {
                    "name": "orders",
                    "source": "analytics.public.orders",
                    "fields": [hidden_field, ansi_field("amount", "amount"), ansi_field("customer_id", "customer_id")],
                    "nonportable_extensions": [{
                        "vendor_name": "COGINITI",
                        "data": {"v": 1, "label": "Orders", "csl": {"package": "pkg/analytics", "block": "orders"}}
                    }]
                },
                {
                    "name": "customers",
                    "source": "analytics.public.customers",
                    "fields": [ansi_field("id", "id")]
                }
            ],
            "relationships": [{
                "name": "customer_orders",
                "from": "orders",
                "to": "customers",
                "from_columns": ["customer_id"],
                "to_columns": ["id"],
                "nonportable_extensions": [{"vendor_name": "COGINITI", "data": {"v": 1, "join_type": "one_to_many"}}]
            }],
            "metrics": [{
                "name": "high_amount_total",
                "expression": {"nonportable_dialects": [{"dialect": "ANSI_SQL", "expression": "SUM(orders.amount)"}]},
                "nonportable_extensions": [{
                    "vendor_name": "COGINITI",
                    "data": {"v": 1, "filter": "amount > 100", "hidden": true, "label": "High Amount"}
                }]
            }]
        });
        let success = run_ok(&doc);
        let orders = &success.files[0].content;
        let customers = &success.files[1].content;

        assert!(orders.contains("csl_package = \"pkg/analytics\""));
        assert!(orders.contains("csl_block = \"orders\""));
        assert!(!orders.contains("table_name"));
        assert!(orders.contains("label = \"Orders\""));
        assert!(orders.contains("hidden = true"));
        assert!(orders.contains("filter = \"amount > 100\""));
        // one_to_many restores the export inversion: the block lives on the
        // one side (the Ossie `to` dataset).
        assert!(customers.contains("relationship \"customer_orders\""));
        assert!(customers.contains("type = \"one_to_many\""));
    }

    #[test]
    fn lossy_constructs_drop_with_diagnostics() {
        let mut time_field = ansi_field("year_num", "year_num");
        time_field["datatype"] = json!("Integer");
        time_field["dimension"] = json!({"is_time": true});
        let doc = json!({
            "version": "0.3.0.dev0",
            "name": "sales",
            "description": "model description",
            "ai_context": "sales things",
            "datasets": [{
                "name": "orders",
                "source": "analytics.public.orders",
                "unique_keys": [["order_number"]],
                "ai_context": "orders, purchases",
                "fields": [time_field],
                "nonportable_extensions": [{"vendor_name": "SNOWFLAKE", "data": {}}]
            }]
        });
        let success = run_ok(&doc);
        let codes_seen: Vec<&str> = success.diagnostics.iter().map(|d| d.code).collect();
        for expected in [
            codes::DROPPED_MODEL_METADATA,
            codes::DROPPED_UNIQUE_KEYS,
            codes::DROPPED_AI_CONTEXT,
            codes::DROPPED_IS_TIME,
            codes::FOREIGN_EXTENSION_DROPPED,
        ] {
            assert!(codes_seen.contains(&expected), "missing {expected} in {codes_seen:?}");
        }
        assert!(success.diagnostics.iter().all(|d| d.severity != Severity::Error));
    }

    #[test]
    fn csl_bound_dataset_skips_the_database_check() {
        // The physical source recorded on export references a different
        // database, but the csl ref replaces it entirely — must not block.
        let doc = document(
            json!([{
                "name": "orders",
                "source": "other_db.public.orders",
                "nonportable_extensions": [{
                    "vendor_name": "COGINITI",
                    "data": {"v": 1, "csl": {"package": "pkg/analytics", "block": "orders"}}
                }]
            }]),
            json!([]),
            json!([]),
        );
        let success = run_ok(&doc);
        assert!(success.files[0].content.contains("csl_package"));
        assert!(!success.diagnostics.iter().any(|d| d.code == codes::DATABASE_UNVERIFIED));
    }

    #[test]
    fn invalid_synonyms_are_dropped_with_warnings() {
        let doc = document(
            json!([{
                "name": "orders",
                "source": "analytics.public.orders",
                "ai_context": {"synonyms": ["purchases", "", "Purchases"]}
            }]),
            json!([]),
            json!([]),
        );
        let success = run_ok(&doc);
        assert_eq!(
            success
                .diagnostics
                .iter()
                .filter(|d| d.code == codes::INVALID_SYNONYM_DROPPED)
                .count(),
            2
        );
        let content = &success.files[0].content;
        assert!(content.contains("purchases"));
        assert!(!content.contains("Purchases"));
    }

    #[test]
    fn generated_files_parse_back_through_the_smdl_parser() {
        let success = run_ok(&sales_document());
        for file in &success.files {
            SmdlFile::parse_standalone(&file.content)
                .unwrap_or_else(|e| panic!("{} does not parse: {e}", file.relative_path));
        }
    }

    // --- existing-layer self-check -------------------------------------

    const CUSTOMERS_SMDL: &str = r#"entity "customers" {
  schema_name = "public"
  table_name = "customers"
  primary_key = ["id"]

  dimension "id" {
    type = "integer"
    expr = "id"
  }
}
"#;

    /// `customers` with a relationship to `orders`, which the existing
    /// layer does not define — dangling until an import brings it.
    const CUSTOMERS_WITH_ORDERS_SMDL: &str = r#"entity "customers" {
  schema_name = "public"
  table_name = "customers"
  primary_key = ["id"]

  dimension "id" {
    type = "integer"
    expr = "id"
  }

  relationship "customers_to_orders" {
    type = "one_to_many"
    expr = "customers.id = orders.customer_id"
  }
}
"#;

    fn existing(path: &str, content: &str) -> LayerFile {
        LayerFile {
            relative_path: path.into(),
            content: content.into(),
        }
    }

    fn run_with_existing(document: &Value, existing_files: Vec<LayerFile>) -> Result<ImportSuccess, ImportFailure> {
        let opts = ImportOptions {
            existing_files,
            ..options()
        };
        import(&serde_json::to_vec(document).unwrap(), &opts)
    }

    fn orders_with_customer_id() -> Value {
        document(
            json!([{
                "name": "orders",
                "source": "analytics.public.orders",
                "fields": [ansi_field("customer_id", "customer_id")]
            }]),
            json!([]),
            json!([]),
        )
    }

    #[test]
    fn dataset_already_an_entity_of_the_target_layer_is_a_conflict() {
        let doc = document(
            json!([{"name": "customers", "source": "analytics.public.customers"}]),
            json!([]),
            json!([]),
        );
        let failure = run_with_existing(&doc, vec![existing("legacy/customers.smdl", CUSTOMERS_SMDL)]).unwrap_err();
        assert_eq!(failure.stage, ImportFailureStage::SemanticValidation);
        assert_eq!(failure.failing_dataset.as_deref(), Some("customers"));
        assert_eq!(failure.diagnostics.len(), 1);
        assert_eq!(failure.diagnostics[0].code, codes::LAYER_CONFLICT);
        assert!(
            failure.failure_reason.contains("legacy/customers.smdl"),
            "reason should name the existing file: {}",
            failure.failure_reason
        );
    }

    #[test]
    fn entity_differing_only_by_case_from_the_target_layer_is_a_conflict() {
        // The catalog holds one of `Customers.smdl` and `customers.smdl`, not
        // both, so the import refuses the pair rather than writing a file the
        // catalog folds into the existing one.
        let doc = document(
            json!([{"name": "customers", "source": "analytics.public.customers"}]),
            json!([]),
            json!([]),
        );
        let upper = CUSTOMERS_SMDL.replace(r#"entity "customers""#, r#"entity "Customers""#);

        let failure = run_with_existing(&doc, vec![existing("legacy/Customers.smdl", &upper)]).unwrap_err();

        assert_eq!(failure.stage, ImportFailureStage::SemanticValidation);
        assert_eq!(failure.failing_dataset.as_deref(), Some("customers"));
        assert_eq!(failure.diagnostics.len(), 1);
        assert_eq!(failure.diagnostics[0].code, codes::LAYER_CONFLICT);
        assert!(
            failure.failure_reason.contains("legacy/Customers.smdl"),
            "reason should name the existing file: {}",
            failure.failure_reason
        );
    }

    #[test]
    fn broken_target_layer_is_attributed_to_the_layer_not_the_document() {
        let doc = orders_with_customer_id();
        let failure = run_with_existing(&doc, vec![existing("broken.smdl", "entity \"x\" {")]).unwrap_err();
        assert_eq!(failure.stage, ImportFailureStage::SemanticValidation);
        assert_eq!(failure.diagnostics[0].code, codes::EXISTING_LAYER_INVALID);
        assert!(failure.failing_dataset.is_none());
        assert!(
            failure.failure_reason.contains("broken.smdl"),
            "{}",
            failure.failure_reason
        );
    }

    #[test]
    fn dangling_reference_the_import_resolves_does_not_block() {
        // The existing layer alone is invalid (it references `orders`) —
        // the union is what must be valid, and it is once `orders` arrives.
        let alone = vec![("customers.smdl".to_string(), CUSTOMERS_WITH_ORDERS_SMDL.to_string())];
        assert!(MetadataProvider::validate_layer_files(&alone, "postgres").is_err());

        let success = run_with_existing(
            &orders_with_customer_id(),
            vec![existing("customers.smdl", CUSTOMERS_WITH_ORDERS_SMDL)],
        )
        .unwrap_or_else(|failure| panic!("expected success, got: {}", failure.failure_reason));
        assert_eq!(success.files.len(), 1, "existing files are not echoed back");
        assert_eq!(success.files[0].relative_path, "orders.smdl");
    }

    #[test]
    fn relationship_to_an_entity_outside_the_document_is_still_skipped() {
        // `existing_files` feeds the self-check only: translation keeps
        // its rule that both relationship endpoints must be datasets of
        // the document, even when the target layer already defines the
        // other entity.
        let doc = document(
            json!([{
                "name": "orders",
                "source": "analytics.public.orders",
                "fields": [ansi_field("customer_id", "customer_id")]
            }]),
            json!([{
                "name": "orders_to_customers",
                "from": "orders",
                "to": "customers",
                "from_columns": ["customer_id"],
                "to_columns": ["id"]
            }]),
            json!([]),
        );
        let success = run_with_existing(&doc, vec![existing("customers.smdl", CUSTOMERS_SMDL)])
            .unwrap_or_else(|failure| panic!("expected success, got: {}", failure.failure_reason));
        assert_eq!(success.counts.relation_count, 0);
        assert_eq!(success.counts.skipped_relationship_count, 1);
        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::RELATIONSHIP_EXCLUDED));
    }

    #[test]
    fn success_reports_the_validated_spec_version() {
        assert_eq!(run_ok(&sales_document()).spec_version, SpecVersion::V0_3_0Dev0);
    }

    fn policy_document(blocks: Value) -> Value {
        let mut doc = document(
            json!([{
                "name": "orders",
                "source": "analytics.public.orders",
                "primary_key": ["id"],
                "fields": [ansi_field("id", "id"), ansi_field("region", "region"), ansi_field("tenant_id", "tenant_id")]
            }]),
            json!([]),
            json!([]),
        );
        doc["nonportable_extensions"] = json!([{"vendor_name": "COGINITI", "data": {"v": 1, "access_policy": blocks}}]);
        doc
    }

    fn policy_block(kind: &str, name: Option<&str>, smdl: &str) -> Value {
        json!({"kind": kind, "name": name, "smdl": smdl})
    }

    const TENANCY: &str = "tenancy {\n  row_filter {\n    field = \"tenant_id\"\n  }\n}";

    fn region_domain(name: &str, region: &str) -> String {
        format!(
            "domain \"{name}\" {{\n  entity \"orders\" {{}}\n  filter \"{name}_only\" {{\n    expr = \"orders.region = '{region}'\"\n  }}\n}}"
        )
    }

    fn policy_file(success: &ImportSuccess) -> Option<&LayerFile> {
        success.files.iter().find(|f| f.relative_path == ACCESS_POLICY_FILE)
    }

    #[test]
    fn a_stashed_access_policy_is_restored_beside_the_entities() {
        let doc = policy_document(json!([
            policy_block("tenancy", None, TENANCY),
            policy_block("domain", Some("emea"), &region_domain("emea", "EMEA")),
        ]));

        let success = run_ok(&doc);

        let file = policy_file(&success).expect("access_policy.smdl");
        assert_eq!(
            file.content,
            format!("{TENANCY}\n\n{}\n", region_domain("emea", "EMEA"))
        );
        let restored = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::ACCESS_POLICY_RESTORED)
            .expect("restored note");
        assert_eq!(restored.severity, Severity::Info);
        assert_eq!(
            restored.message,
            "restored the tenancy, domain 'emea' from the COGINITI extension into 'access_policy.smdl'"
        );
        let files: Vec<(String, String)> = success
            .files
            .iter()
            .map(|f| (f.relative_path.clone(), f.content.clone()))
            .collect();
        let metadata = MetadataProvider::layer_files_metadata(&files, "snowflake").unwrap();
        assert_eq!(metadata.domains[0].name, "emea");
        assert_eq!(metadata.tenancy.unwrap().row_filter.default_field, "tenant_id");
    }

    #[test]
    fn a_stashed_block_the_target_layer_cannot_take_is_left_out_with_a_warning() {
        let parameter = "connection_parameter \"region\" {\n  type = \"text\"\n}";
        let doc = policy_document(json!([
            policy_block("connection_parameter", Some("region"), parameter),
            policy_block("tenancy", None, TENANCY),
            policy_block("domain", Some("emea"), &region_domain("emea", "EMEA")),
            policy_block("domain", Some("apac"), &region_domain("apac", "APAC")),
        ]));
        let layer_policy = format!("{parameter}\n\n{TENANCY}\n\n{}\n", region_domain("emea", "EU"));

        let success = run_with_existing(&doc, vec![existing("semantic/policy.smdl", &layer_policy)])
            .unwrap_or_else(|failure| panic!("expected success, got: {}", failure.failure_reason));

        let refused: Vec<&str> = success
            .diagnostics
            .iter()
            .filter(|d| d.code == codes::ACCESS_POLICY_NOT_RESTORED)
            .map(|d| d.message.as_str())
            .collect();
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert!(
            refused[0].starts_with("the tenancy from the COGINITI extension was not restored: ")
                && refused[0].contains("duplicate tenancy policy"),
            "{}",
            refused[0]
        );
        assert!(
            refused[1].starts_with("domain 'emea' from the COGINITI extension was not restored: ")
                && refused[1].contains("Duplicate domain 'emea'"),
            "{}",
            refused[1]
        );
        assert_eq!(
            policy_file(&success).expect("access_policy.smdl").content,
            format!("{}\n", region_domain("apac", "APAC"))
        );
    }

    #[test]
    fn a_stashed_block_that_is_not_the_block_it_names_is_refused() {
        let doc = policy_document(json!([
            policy_block(
                "domain",
                Some("emea"),
                "entity \"evil\" {\n  table_name = \"secrets\"\n}"
            ),
            policy_block("domain", Some("apac"), &region_domain("emea", "EMEA")),
        ]));

        let success = run_ok(&doc);

        let refused: Vec<&str> = success
            .diagnostics
            .iter()
            .filter(|d| d.code == codes::ACCESS_POLICY_NOT_RESTORED)
            .map(|d| d.message.as_str())
            .collect();
        assert_eq!(
            refused,
            [
                "domain 'emea' from the COGINITI extension was not restored: its smdl is not exactly one domain \
                 block named 'emea'",
                "domain 'apac' from the COGINITI extension was not restored: its smdl is not exactly one domain \
                 block named 'apac'",
            ]
        );
        assert!(policy_file(&success).is_none());
        assert!(success.files.iter().all(|f| !f.content.contains("evil")));
    }

    #[test]
    fn an_entity_the_target_layer_tenancy_cannot_filter_is_a_conflict() {
        let doc = document(
            json!([{"name": "orders", "source": "analytics.public.orders", "fields": [ansi_field("id", "id")]}]),
            json!([]),
            json!([]),
        );

        let failure = run_with_existing(&doc, vec![existing("semantic/policy.smdl", TENANCY)])
            .expect_err("the layer would not load");

        assert_eq!(failure.diagnostics[0].code, codes::LAYER_CONFLICT);
        assert!(
            failure
                .failure_reason
                .contains("entity 'orders' has no dimension 'tenant_id', so tenancy cannot filter it"),
            "{}",
            failure.failure_reason
        );
    }

    #[test]
    fn a_target_layer_with_a_templated_domain_takes_an_import_without_a_platform() {
        let doc = document(
            json!([{"name": "customers", "source": "analytics.public.customers", "fields": [ansi_field("id", "id")]}]),
            json!([]),
            json!([]),
        );
        let layer = r#"
entity "orders" {
  table_name = "orders"
  dimension "region" {
    type = "text"
    expr = "region"
  }
}

domain_template "by_region" {
  parameter "region" {
    type = "text"
  }
  entity "orders" {}
  filter "in_region" {
    expr = "orders.region = ${region}"
  }
}

domain "emea" {
  template = "by_region"
  values = {
    region = "EMEA"
  }
}
"#;
        let opts = ImportOptions {
            platform: String::new(),
            existing_files: vec![existing("semantic/layer.smdl", layer)],
            ..options()
        };

        let result = import(&serde_json::to_vec(&doc).unwrap(), &opts);

        assert!(
            result.is_ok(),
            "{:?}",
            result.err().map(|failure| failure.failure_reason)
        );
    }

    #[test]
    fn a_stashed_block_returns_to_the_file_it_was_authored_in() {
        let template = "domain_template \"by_region\" {\n  parameter \"region\" {\n    type = \"text\"\n  }\n  entity \"orders\" {}\n  filter \"in_region\" {\n    expr = \"orders.region = ${region}\"\n  }\n}";
        let from_template =
            "domain \"apac\" {\n  template = \"by_region\"\n  values = {\n    region = \"APAC\"\n  }\n}";
        let mut in_domains = policy_block("domain", Some("apac"), from_template);
        in_domains["file"] = json!("domains.smdl");
        let mut template_after = policy_block("domain_template", Some("by_region"), template);
        template_after["file"] = json!("domains.smdl");
        let mut in_entity_file = policy_block("domain", Some("emea"), &region_domain("emea", "EMEA"));
        in_entity_file["file"] = json!("orders.smdl");
        let mut outside = policy_block("domain", Some("amer"), &region_domain("amer", "AMER"));
        outside["file"] = json!("../amer.smdl");
        // the domain precedes its template, as a layer file may have it
        let doc = policy_document(json!([in_domains, template_after, in_entity_file, outside]));

        let success = run_ok(&doc);

        let content = |path: &str| {
            success
                .files
                .iter()
                .find(|f| f.relative_path == path)
                .unwrap_or_else(|| panic!("no {path}"))
                .content
                .clone()
        };
        assert_eq!(content("domains.smdl"), format!("{from_template}\n\n{template}\n"));
        assert!(
            content("orders.smdl").starts_with("entity \"orders\"")
                && content("orders.smdl").ends_with(&format!("}}\n\n{}\n", region_domain("emea", "EMEA"))),
            "{}",
            content("orders.smdl")
        );
        assert_eq!(
            content(ACCESS_POLICY_FILE),
            format!("{}\n", region_domain("amer", "AMER"))
        );
        let restored = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::ACCESS_POLICY_RESTORED)
            .expect("restored note");
        assert_eq!(
            restored.message,
            "restored domain 'apac', domain_template 'by_region', domain 'emea', domain 'amer' from the COGINITI \
             extension into 'domains.smdl', 'orders.smdl', 'access_policy.smdl'"
        );
    }
}
