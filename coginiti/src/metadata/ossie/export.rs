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

//! `.smdl` → Ossie export conversion.
//!
//! Takes a loaded [`Metadata`] and renders an Ossie YAML document
//! (spec 0.3.0.dev0, `ANSI_SQL` expressions only). What maps cleanly is
//! exported; what Ossie cannot represent is excluded, counted, and
//! reported through diagnostics — never discarded silently. Everything
//! smdl-only that survives rides in the `COGINITI` non-portable extension.

use crate::metadata::ossie::extensions::{
    CoginitiExtension, CslRef, CumulativeRef, NonAdditiveRef, PolicyBlock, COGINITI_VENDOR,
};
use crate::metadata::ossie::model::{
    AiContext, Cardinality, Dataset, DialectExpression, Expression, Field, Metric, NonportableExtension, OssieDataType,
    OssieDialect, OssieDocument, Relationship as OssieRelationship, SemanticModel, Source, StructuredAiContext,
    StructuredSource,
};
use crate::metadata::ossie::schema;
use crate::metadata::ossie::{codes, Diagnostic, Severity};
use crate::metadata::{
    AggregationType, CslResolution, CumulativeFrame, CumulativeMeasure, CumulativeUnit, DataType, DomainSource, Entity,
    EntitySource, Measure, MeasureKind, Metadata,
};
use crate::parsing_common::sql_expression::parse_expression;
use crate::sqlparser::ast as SqlAst;
use crate::sqlparser::dialect::Dialect;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

pub const EXPORT_SPEC_VERSION: &str = schema::SpecVersion::EXPORTED.as_str();

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExportCounts {
    pub dataset_count: u32,
    pub metric_count: u32,
    pub relationship_count: u32,
    pub excluded_dataset_count: u32,
    pub excluded_metric_count: u32,
    pub excluded_relationship_count: u32,
}

#[derive(Debug)]
pub struct ExportSuccess {
    /// The Ossie YAML document, schema-validated before being returned.
    pub yaml: String,
    pub counts: ExportCounts,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFailureStage {
    /// Produced by the service layer when the layer cannot be fetched.
    LayerFetch,
    /// Produced by the service layer when an .smdl asset fails to load.
    SmdlParse,
    Generation,
    OutputValidation,
}

#[derive(Debug)]
pub struct ExportFailure {
    pub stage: ExportFailureStage,
    pub failure_reason: String,
    /// Layer-relative path of the failing asset, when one is responsible.
    pub failing_asset: Option<String>,
    pub diagnostics: Vec<Diagnostic>,
}

impl ExportFailure {
    pub fn new(stage: ExportFailureStage, reason: impl Into<String>) -> Self {
        ExportFailure {
            stage,
            failure_reason: reason.into(),
            failing_asset: None,
            diagnostics: Vec::new(),
        }
    }
}

/// The blocking reason as an error, then the warnings gathered on the way.
fn nothing_exportable(reason: &str, gathered: Vec<Diagnostic>) -> Vec<Diagnostic> {
    let mut diagnostics = vec![Diagnostic::new(Severity::Error, codes::NOTHING_EXPORTABLE, reason)];
    diagnostics.extend(gathered);
    crate::metadata::ossie::elide_extra_diagnostics(&mut diagnostics);
    diagnostics
}

/// Render one loaded layer as an Ossie YAML document: a single semantic
/// model named after the layer, its properties at the document root. Ossie
/// holds one model per document, so a project exports one document per
/// layer.
pub fn export(metadata: &Metadata) -> Result<ExportSuccess, ExportFailure> {
    let mut counts = ExportCounts::default();
    let mut diagnostics = Vec::new();
    let Some(model) = export_model(metadata, &mut counts, &mut diagnostics) else {
        let mut failure = ExportFailure::new(
            ExportFailureStage::Generation,
            "the layer has no exportable datasets (Ossie requires at least one)",
        );
        failure.diagnostics = nothing_exportable(&failure.failure_reason, diagnostics);
        return Err(failure);
    };
    // The smdl loader keys entities case-sensitively.
    report_shared_dataset_names(&model, &mut diagnostics);

    let document = OssieDocument {
        version: EXPORT_SPEC_VERSION.to_string(),
        model,
    };

    let yaml = serde_yaml_bw::to_string(&document).map_err(|error| {
        ExportFailure::new(
            ExportFailureStage::Generation,
            format!("failed to serialize the Ossie document: {error}"),
        )
    })?;
    // The YAML, not the document it came from: the text is what the caller parses.
    validate_output(&yaml)?;

    crate::metadata::ossie::elide_extra_diagnostics(&mut diagnostics);
    Ok(ExportSuccess {
        yaml,
        counts,
        diagnostics,
    })
}

/// Warn when an exported name is one the importer will refuse. Legal Ossie
/// still, so a warning rather than an exclusion.
fn report_unimportable_name(diagnostics: &mut Vec<Diagnostic>, kind: &str, dataset: Option<&str>, name: &str) {
    // A dataset becomes a file as well as an identifier; import holds it to both.
    let reason = crate::metadata::ossie::import::invalid_identifier_reason(name).or_else(|| {
        (kind == "dataset")
            .then(|| crate::metadata::ossie::import::invalid_name_reason(name))
            .flatten()
    });
    let Some(reason) = reason else {
        return;
    };
    let mut diagnostic = Diagnostic::new(
        Severity::Warning,
        codes::NAME_NOT_IMPORTABLE,
        format!(
            "{kind} '{name}' will not re-import into a Coginiti layer: {reason}; import refuses the whole \
             document until it is renamed"
        ),
    );
    if let Some(dataset) = dataset {
        diagnostic = diagnostic.with_dataset(dataset);
    }
    diagnostics.push(diagnostic);
}

/// One layer as a semantic model, or `None` when nothing in it is exportable.
fn export_model(
    metadata: &Metadata,
    counts: &mut ExportCounts,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<SemanticModel> {
    // Parse expressions with the platform's own dialect (generic fallback
    // for unregistered platforms), matching how the rest of the codebase
    // reads .smdl expressions.
    let dialect = crate::metadata::ossie::ExpressionDialect::for_platform(&metadata.platform);
    // Label exported expressions with the platform's dialect token when it
    // has one; ANSI_SQL is the only slot for DataFusion and an unregistered
    // platform.
    let writer = ExpressionWriter {
        label: crate::metadata::ossie::import::preferred_dialect(&metadata.platform).unwrap_or(OssieDialect::AnsiSql),
        dialect: dialect.dialect(),
    };

    let excluded_entities = exclude_entities(metadata, counts, diagnostics);
    let exportable: Vec<&Entity> = metadata
        .entities
        .iter()
        .filter(|entity| !excluded_entities.contains(entity.name.as_str()))
        .collect();

    if exportable.is_empty() {
        return None;
    }

    // Model-scoped SQL, keys and relationships name fields only; a physical
    // column none declares gets a hidden field, allocated while they export.
    let mut declared = DeclaredColumns::new(&exportable);
    let (mut dataset_metrics, metrics) = export_metrics(
        &exportable,
        dialect.dialect(),
        &writer,
        &mut declared,
        counts,
        diagnostics,
    );
    let relationships = export_relationships(
        metadata,
        &excluded_entities,
        dialect.dialect(),
        &mut declared,
        counts,
        diagnostics,
    );
    let datasets: Vec<Dataset> = exportable
        .iter()
        .map(|entity| {
            let metrics = dataset_metrics.remove(entity.name.as_str()).unwrap_or_default();
            export_dataset(entity, &writer, metrics, &mut declared, diagnostics)
        })
        .collect();
    declared.report(diagnostics);

    // `table_source` writes the structured form where the dotted string would
    // rebind; the cases where it keeps the string are warned about here. Compare
    // the round trip against the binding, not merely against being a table.
    for dataset in &datasets {
        let Some(EntitySource::Table {
            schema_name,
            table_name,
        }) = exportable
            .iter()
            .find(|entity| entity.name == dataset.name)
            .and_then(|entity| entity.source.as_ref())
        else {
            continue;
        };
        use crate::metadata::ossie::import::SourceKind;
        let round_trip = crate::metadata::ossie::import::source_kind(&dataset.source);
        let reason = match &round_trip {
            SourceKind::Table {
                database: None,
                schema,
                table,
            } if schema == schema_name && table == table_name => continue,
            // `db.schema.table`: import keeps schema and table and checks the
            // database against the project connection, refusing a mismatch
            SourceKind::Table {
                database: Some(database),
                schema: Some(schema),
                table,
            } if schema_name.as_deref() == Some(format!("{database}.{schema}").as_str()) && table == table_name => {
                format!(
                    "dataset '{}': source '{}' names database '{database}'; it re-imports as table '{table}' in \
                     schema '{schema}' only into a project whose connection uses database '{database}'; a \
                     project whose connection uses another database refuses the whole document",
                    dataset.name, dataset.source
                )
            }
            SourceKind::Table {
                schema: Some(schema),
                table,
                ..
            } => format!(
                "dataset '{}': source '{}' will re-import as table '{table}' in schema '{schema}', \
                 not the table it was exported from",
                dataset.name, dataset.source
            ),
            SourceKind::Table {
                schema: None, table, ..
            } => format!(
                "dataset '{}': source '{}' will re-import as table '{table}', not the table it was \
                 exported from",
                dataset.name, dataset.source
            ),
            SourceKind::Query(_) => format!(
                "dataset '{}': source '{}' will re-import as a query entity, not the table it was \
                 exported from",
                dataset.name, dataset.source
            ),
            SourceKind::Empty => format!("dataset '{}' has an empty source and will fail re-import", dataset.name),
            SourceKind::TooManyParts(_) => unreachable!("export writes at most a schema and a table"),
        };
        diagnostics
            .push(Diagnostic::new(Severity::Warning, codes::SOURCE_NOT_IMPORTABLE, reason).with_dataset(&dataset.name));
    }

    // The model name becomes a folder, so it answers to the file rule.
    if let Some(reason) = crate::metadata::ossie::import::invalid_name_reason(&metadata.catalog_name) {
        diagnostics.push(Diagnostic::new(
            Severity::Warning,
            codes::NAME_NOT_IMPORTABLE,
            format!(
                "semantic model '{}' will not re-import into a Coginiti layer: {}",
                metadata.catalog_name, reason
            ),
        ));
    }
    for dataset in &datasets {
        report_unimportable_name(diagnostics, "dataset", Some(&dataset.name), &dataset.name);
        for field in &dataset.fields {
            report_unimportable_name(diagnostics, "field", Some(&dataset.name), &field.name);
        }
    }
    for dataset in &datasets {
        for metric in &dataset.metrics {
            report_unimportable_name(diagnostics, "metric", Some(&dataset.name), &metric.name);
        }
    }
    for metric in &metrics {
        report_unimportable_name(diagnostics, "metric", None, &metric.name);
    }
    for relationship in &relationships {
        report_unimportable_name(diagnostics, "relationship", None, &relationship.name);
    }

    counts.dataset_count += datasets.len() as u32;
    counts.metric_count += (metrics.len() + datasets.iter().map(|d| d.metrics.len()).sum::<usize>()) as u32;
    counts.relationship_count += relationships.len() as u32;

    // First, so a long report cannot elide what a consumer of the document
    // no longer enforces.
    let mut policy_diagnostics = Vec::new();
    let access_policy = export_access_policy(metadata, &excluded_entities, &mut policy_diagnostics);
    diagnostics.splice(0..0, policy_diagnostics);

    Some(SemanticModel {
        name: metadata.catalog_name.clone(),
        description: None,
        ai_context: None,
        datasets,
        relationships,
        metrics,
        nonportable_extensions: access_policy
            .map(|blocks| {
                coginiti_extension(CoginitiExtension {
                    v: crate::metadata::ossie::extensions::COGINITI_EXTENSION_VERSION,
                    access_policy: Some(blocks),
                    ..CoginitiExtension::default()
                })
            })
            .unwrap_or_default(),
    })
}

/// The layer's connection parameters, domain templates, tenancy and domains,
/// stashed as their authored smdl for re-import, in the order and with the
/// file names the layer has them, with a warning for each domain and for the
/// tenancy: Ossie has neither, so every other consumer reads the ungoverned
/// model. A block that names an excluded entity is not stashed, since the
/// layer a re-import builds could not load it.
fn export_access_policy(
    metadata: &Metadata,
    excluded_entities: &HashSet<&str>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Vec<PolicyBlock>> {
    let source_map = &metadata.source_map;
    // The authored block, its file name and its place in the layer.
    let authored = |kind: &str, name: Option<&str>, span: Option<crate::metadata::Span>| {
        let span = span?;
        let (file_index, start, _) = source_map.resolve(span)?;
        let smdl = source_map.snippet(span)?.to_string();
        let file = std::path::Path::new(source_map.path_at(file_index)?)
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_string);
        Some((
            (file_index, start),
            PolicyBlock {
                kind: kind.to_string(),
                name: name.map(str::to_string),
                smdl,
                file,
            },
        ))
    };
    let rule_entities = |rules: &[crate::metadata::DomainEntityRule],
                         filters: &[crate::metadata::DomainFilterDefinition]| {
        rules
            .iter()
            .map(|rule| rule.entity.clone())
            .chain(filters.iter().flat_map(|filter| filter.unfiltered.iter().cloned()))
            .collect::<Vec<_>>()
    };
    // Why a block stays out of the stash, if it does.
    let unstashable = |block: &Option<_>, entities: &[String]| match (
        block.is_some(),
        entities
            .iter()
            .find(|entity| excluded_entities.contains(entity.as_str())),
    ) {
        (_, Some(entity)) => Some(format!("it names entity '{entity}', which was excluded")),
        (false, None) => Some("its smdl source is not available".to_string()),
        (true, None) => None,
    };
    let restore_note = |why_not: &Option<String>| match why_not {
        None => "a Coginiti re-import restores it from the COGINITI extension".to_string(),
        Some(why) => format!("{why}, so a Coginiti re-import does not restore it either"),
    };

    let mut blocks = Vec::new();
    for parameter in &metadata.connection_parameters {
        blocks.extend(authored(
            PolicyBlock::CONNECTION_PARAMETER,
            Some(&parameter.name),
            parameter.spans.def,
        ));
    }
    let mut unstashed_templates = HashMap::new();
    for template in &metadata.domain_templates {
        let block = authored(PolicyBlock::DOMAIN_TEMPLATE, Some(&template.name), template.spans.def);
        match unstashable(&block, &rule_entities(&template.entities, &template.filters)) {
            Some(why) => {
                unstashed_templates.insert(template.name.as_str(), why);
            }
            None => blocks.extend(block),
        }
    }
    if let Some(tenancy) = &metadata.tenancy {
        let block = authored(PolicyBlock::TENANCY, None, tenancy.spans.def);
        let row_filter = &tenancy.row_filter;
        let entities: Vec<String> = row_filter
            .shared_entities
            .iter()
            .cloned()
            .chain(row_filter.entity_overrides.iter().map(|o| o.entity.clone()))
            .collect();
        let why_not = unstashable(&block, &entities);
        diagnostics.push(Diagnostic::new(
            Severity::Warning,
            codes::ACCESS_POLICY_NOT_PORTABLE,
            format!(
                "the layer's tenancy has no Ossie equivalent: a consumer of the document reads the rows of \
                 every tenant, without the row filter on field '{}'; {}",
                row_filter.default_field,
                restore_note(&why_not)
            ),
        ));
        if why_not.is_none() {
            blocks.extend(block);
        }
    }
    for domain in &metadata.domains {
        let block = authored(PolicyBlock::DOMAIN, Some(&domain.name), domain.spans.def);
        let (origin, filters, why_not) = match &domain.source {
            DomainSource::Inline { entities, filters } => (
                "",
                filters.as_slice(),
                unstashable(&block, &rule_entities(entities, filters)),
            ),
            DomainSource::TemplateInstance { template, .. } => {
                let definition = metadata.domain_templates.iter().find(|t| &t.name == template);
                let why_not = match unstashed_templates.get(template.as_str()) {
                    Some(why) => Some(format!("its template '{template}' is not stashed: {why}")),
                    None => unstashable(&block, &[]),
                };
                (
                    " (from its template)",
                    definition.map(|t| t.filters.as_slice()).unwrap_or_default(),
                    why_not,
                )
            }
        };
        let filtered = match filters {
            [] => String::new(),
            [filter] => format!(" and without its filter '{}'", filter.name),
            _ => format!(
                " and without its filters '{}'",
                filters.iter().map(|f| f.name.as_str()).collect::<Vec<_>>().join("', '")
            ),
        };
        diagnostics.push(Diagnostic::new(
            Severity::Warning,
            codes::ACCESS_POLICY_NOT_PORTABLE,
            format!(
                "domain '{}' has no Ossie equivalent: a consumer of the document reads the model without the \
                 domain's selection of entities and fields{origin}{filtered}; {}",
                domain.name,
                restore_note(&why_not)
            ),
        ));
        if why_not.is_none() {
            blocks.extend(block);
        }
    }
    // Connection parameters alone govern nothing.
    if blocks.iter().all(|(_, b)| b.kind == PolicyBlock::CONNECTION_PARAMETER) {
        return None;
    }
    blocks.sort_by_key(|(place, _)| *place);
    Some(blocks.into_iter().map(|(_, block)| block).collect())
}

/// Dataset names that collide once the catalog folds them case-insensitively:
/// importing the document would reject the duplicate. The first spelling
/// keeps the name, the later one gets the diagnostic.
fn report_shared_dataset_names(model: &SemanticModel, diagnostics: &mut Vec<Diagnostic>) {
    let mut owners: HashMap<String, &str> = HashMap::new();
    for dataset in &model.datasets {
        match owners.entry(dataset.name.to_lowercase()) {
            Entry::Occupied(owner) => diagnostics.push(
                Diagnostic::new(
                    Severity::Warning,
                    codes::DATASET_NAME_SHARED,
                    format!(
                        "dataset '{}' collides with dataset '{}'; the two differ only in case, and \
                         importing the document into one Coginiti layer would reject the duplicate",
                        dataset.name,
                        owner.get()
                    ),
                )
                .with_dataset(&dataset.name),
            ),
            Entry::Vacant(slot) => {
                slot.insert(dataset.name.as_str());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Entity exclusion (and its cascade bookkeeping)
// ---------------------------------------------------------------------------

/// Entities with no exportable physical binding. Their measures are
/// counted as excluded metrics here; relationships touching them are
/// excluded in [`export_relationships`].
fn exclude_entities<'m>(
    metadata: &'m Metadata,
    counts: &mut ExportCounts,
    diagnostics: &mut Vec<Diagnostic>,
) -> HashSet<&'m str> {
    let mut excluded: HashSet<&str> = HashSet::new();
    for entity in &metadata.entities {
        let reason = match &entity.source {
            // The schema requires a non-empty `source`.
            Some(EntitySource::Table {
                schema_name,
                table_name,
            }) if physical_source(schema_name.as_deref(), table_name).is_empty() => empty_source_exclusion(entity),
            Some(EntitySource::Query(sql)) if sql.is_empty() => empty_source_exclusion(entity),
            Some(EntitySource::Table { .. }) | Some(EntitySource::Query(_)) => continue,
            Some(EntitySource::CslBlock {
                resolution: Some(CslResolution::Resolved { .. }),
                ..
            }) => continue,
            Some(EntitySource::CslBlock { package, block, .. }) => (
                codes::CSL_ENTITY_EXCLUDED,
                format!(
                    "entity '{}': CSL block '{}/{}' is not resolved; {}",
                    entity.name,
                    package,
                    block,
                    excluded_with_measures(entity)
                ),
            ),
            None => (
                codes::ENTITY_EXCLUDED,
                format!(
                    "entity '{}' declares no source; {}",
                    entity.name,
                    excluded_with_measures(entity)
                ),
            ),
        };
        excluded.insert(entity.name.as_str());
        counts.excluded_dataset_count += 1;
        counts.excluded_metric_count += entity.measures.len() as u32;
        diagnostics.push(Diagnostic::new(Severity::Warning, reason.0, reason.1).with_dataset(&entity.name));
    }
    excluded
}

fn empty_source_exclusion(entity: &Entity) -> (&'static str, String) {
    (
        codes::ENTITY_EXCLUDED,
        format!(
            "entity '{}' has an empty source, which Ossie does not allow; {}",
            entity.name,
            excluded_with_measures(entity)
        ),
    )
}

/// What an entity exclusion takes with it, its measures by count.
fn excluded_with_measures(entity: &Entity) -> String {
    match entity.measures.len() {
        0 => "the entity was excluded".to_string(),
        1 => "the entity and its measure were excluded".to_string(),
        count => format!("the entity and its {count} measures were excluded"),
    }
}

// ---------------------------------------------------------------------------
// Datasets and fields
// ---------------------------------------------------------------------------

fn export_dataset(
    entity: &Entity,
    writer: &ExpressionWriter<'_>,
    metrics: Vec<Metric>,
    declared: &mut DeclaredColumns,
    diagnostics: &mut Vec<Diagnostic>,
) -> Dataset {
    let (source, csl_ref) = match &entity.source {
        Some(EntitySource::Query(sql)) => (Source::Text(sql.clone()), None),
        Some(EntitySource::Table {
            schema_name,
            table_name,
        }) => (table_source(schema_name.as_deref(), table_name), None),
        Some(EntitySource::CslBlock {
            package,
            block,
            resolution:
                Some(CslResolution::Resolved {
                    schema_name,
                    table_name,
                }),
        }) => (
            table_source(schema_name.as_deref(), table_name),
            Some(CslRef {
                package: package.clone(),
                block: block.clone(),
            }),
        ),
        // Unresolved CSL and source-less entities were excluded upfront.
        _ => unreachable!("non-exportable entity reached export_dataset"),
    };

    declared.serve(format!("the primary key of entity '{}'", entity.name));
    let primary_key = entity
        .primary_key
        .iter()
        .map(|column| declared.named_field(entity, &qualifier(column)))
        .collect();
    let fields = entity
        .dimensions
        .iter()
        .map(|dimension| export_field(entity, dimension, writer, diagnostics))
        .chain(declared.added(&entity.name).iter().map(|(column, name)| Field {
            name: name.clone(),
            expression: writer.expression(column),
            dimension: None,
            label: None,
            description: None,
            datatype: None,
            ai_context: None,
            nonportable_extensions: coginiti_extension(CoginitiExtension {
                v: crate::metadata::ossie::extensions::COGINITI_EXTENSION_VERSION,
                hidden: Some(true),
                ..Default::default()
            }),
        }))
        .collect();

    Dataset {
        name: entity.name.clone(),
        source,
        primary_key,
        unique_keys: Vec::new(),
        description: entity.description.clone(),
        ai_context: synonyms_context(&entity.synonyms),
        fields,
        metrics,
        nonportable_extensions: coginiti_extension(CoginitiExtension {
            v: crate::metadata::ossie::extensions::COGINITI_EXTENSION_VERSION,
            label: entity.label.clone(),
            csl: csl_ref,
            ..Default::default()
        }),
    }
}

fn export_field(
    entity: &Entity,
    dimension: &crate::metadata::Dimension,
    writer: &ExpressionWriter<'_>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Field {
    // A field expression reads source columns only, so another dimension it
    // names is spliced in as that dimension's own expression.
    let splicer = Splicer::new(&[entity], writer.dialect);
    let mut field_expr = None;
    let expr = match source_sql(entity, dimension, &splicer, &mut Vec::new()) {
        Ok(Some(sql)) => {
            field_expr = Some(dimension.expr.clone());
            sql
        }
        Ok(None) => dimension.expr.clone(),
        Err(reason) => {
            diagnostics.push(
                Diagnostic::new(
                    Severity::Warning,
                    codes::FIELD_APPROXIMATED,
                    format!(
                        "field '{}.{}' was exported with its expression as written, which names another \
                         field: {reason}",
                        entity.name, dimension.name
                    ),
                )
                .with_dataset(&entity.name)
                .with_item(&dimension.name),
            );
            dimension.expr.clone()
        }
    };
    Field {
        name: dimension.name.clone(),
        expression: writer.expression(&expr),
        dimension: None,
        label: dimension.label.clone(),
        description: dimension.description.clone(),
        datatype: Some(ossie_datatype(dimension.data_type)),
        ai_context: synonyms_context(&dimension.synonyms),
        nonportable_extensions: coginiti_extension(CoginitiExtension {
            v: crate::metadata::ossie::extensions::COGINITI_EXTENSION_VERSION,
            hidden: dimension.hidden.then_some(true),
            field_expr,
            ..Default::default()
        }),
    }
}

/// A dimension's expression over source columns only: every other dimension
/// it names (bare, or qualified with the entity or its table) is replaced by
/// that dimension's own expression, recursively; a name that is no other
/// dimension is a column and stays bare. `Ok(None)` when the expression names
/// no other dimension and no self-qualified column, so it is written as
/// authored. `visiting` is the chain
/// of dimensions being expanded; a cycle is an error.
fn source_sql(
    entity: &Entity,
    dimension: &crate::metadata::Dimension,
    splicer: &Splicer<'_>,
    visiting: &mut Vec<String>,
) -> Result<Option<String>, String> {
    use crate::sqlparser::ast::visit_expressions_mut;
    if visiting.contains(&dimension.name) {
        return Err(format!(
            "dimension '{}' is circular ({} -> {})",
            dimension.name,
            visiting.join(" -> "),
            dimension.name
        ));
    }
    let mut expr = match parse_expression(&dimension.expr, splicer.dialect) {
        Ok(expr) => expr,
        // the field itself in syntax the parser lacks: written as authored
        Err(_) if visiting.is_empty() => return Ok(None),
        Err(error) => return Err(format!("dimension '{}' does not parse: {error}", dimension.name)),
    };
    visiting.push(dimension.name.clone());
    let mut splices: Vec<(String, String)> = Vec::new();
    let mut unqualified = false;
    let mut failure: Option<String> = None;
    let _ = visit_expressions_mut(&mut expr, |node: &mut SqlAst::Expr| {
        let column = match node {
            SqlAst::Expr::Identifier(ident) => ident.clone(),
            SqlAst::Expr::CompoundIdentifier(parts)
                if parts.len() == 2 && is_self_qualifier(entity, &parts[0].value) =>
            {
                unqualified = true;
                parts[1].clone()
            }
            _ => return ControlFlow::Continue(()),
        };
        let name = &column.value;
        // the dimension being defined resolves physically
        let referenced = (*name != dimension.name)
            .then(|| entity.dimensions.iter().find(|d| d.name == *name))
            .flatten();
        let Some(referenced) = referenced else {
            *node = SqlAst::Expr::Identifier(column);
            return ControlFlow::Continue(());
        };
        match source_sql(entity, referenced, splicer, visiting) {
            Ok(inner) => {
                let inner = inner.unwrap_or_else(|| referenced.expr.clone());
                let atomic = parse_expression(&inner, splicer.dialect).is_ok_and(|parsed| {
                    matches!(
                        parsed,
                        SqlAst::Expr::Identifier(_) | SqlAst::Expr::CompoundIdentifier(_)
                    )
                });
                let placeholder = splicer.placeholder(splices.len());
                *node = SqlAst::Expr::Identifier(SqlAst::Ident::new(placeholder.clone()));
                splices.push((placeholder, if atomic { inner } else { format!("({inner})") }));
                ControlFlow::Continue(())
            }
            Err(reason) => {
                failure = Some(reason);
                ControlFlow::Break(())
            }
        }
    });
    visiting.pop();
    if let Some(reason) = failure {
        return Err(reason);
    }
    if splices.is_empty() && !unqualified {
        return Ok(None);
    }
    let mut sql = expr.to_string();
    for (placeholder, replacement) in &splices {
        sql = sql.replace(placeholder, replacement);
    }
    Ok(Some(sql))
}

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

/// Plain measures over their own entity become dataset-scoped metrics of
/// their dataset; derived measures and those reaching another entity become
/// model-scoped.
/// Returns the dataset-scoped metrics per entity and the model-scoped ones.
fn export_metrics(
    exportable: &[&Entity],
    dialect: &dyn Dialect,
    writer: &ExpressionWriter<'_>,
    declared: &mut DeclaredColumns,
    counts: &mut ExportCounts,
    diagnostics: &mut Vec<Diagnostic>,
) -> (HashMap<String, Vec<Metric>>, Vec<Metric>) {
    let mut dataset_metrics: HashMap<String, Vec<Metric>> = HashMap::new();
    let mut metrics: Vec<Metric> = Vec::new();
    let splicer = Splicer::new(exportable, dialect);

    // Dataset-scoped first: their names claim the dataset namespace the
    // hidden fields of the model-scoped pass then avoid.
    for model_scoped in [false, true] {
        for entity in exportable {
            let in_pass = |measure: &&Measure| {
                (measure.is_derived() || reaches_another_entity(entity, measure, dialect)) == model_scoped
            };
            for measure in entity.measures.iter().filter(in_pass) {
                let mut exclude = |reason: String| {
                    counts.excluded_metric_count += 1;
                    diagnostics.push(
                        Diagnostic::new(Severity::Warning, codes::MEASURE_NOT_EXPORTABLE, reason)
                            .with_dataset(&entity.name)
                            .with_item(&measure.name),
                    );
                };

                declared.serve(format!("measure '{}.{}'", entity.name, measure.name));
                let checkpoint = declared.checkpoint();
                let exported = match export_expression(exportable, entity, measure, &splicer, declared, model_scoped) {
                    Ok(exported) => exported,
                    Err(reason) => {
                        // an excluded measure leaves no hidden field behind
                        declared.rollback(checkpoint);
                        exclude(reason);
                        continue;
                    }
                };
                if exported.approximated {
                    diagnostics.push(
                        Diagnostic::new(
                            Severity::Warning,
                            codes::MEASURE_APPROXIMATED,
                            format!(
                                "measure '{}.{}' was exported as SQL over more than one dataset; the numbers \
                                 are exact only for a consumer that aggregates each referenced measure at its \
                                 own grain (the derived formula is preserved in the COGINITI extension)",
                                entity.name, measure.name
                            ),
                        )
                        .with_dataset(&entity.name)
                        .with_item(&measure.name),
                    );
                }

                if let MeasureKind::Cumulative(cumulative) = &measure.kind {
                    diagnostics.push(
                        Diagnostic::new(
                            Severity::Warning,
                            codes::MEASURE_APPROXIMATED,
                            format!(
                                "measure '{}.{}' was exported as a window over its base measure; the numbers are \
                             exact only for a consumer that groups by '{}' alone (the cumulative definition is \
                             preserved in the COGINITI extension)",
                                entity.name, measure.name, cumulative.time_dimension
                            ),
                        )
                        .with_dataset(&entity.name)
                        .with_item(&measure.name),
                    );
                }
                if let MeasureKind::NonAdditive(non_additive) = &measure.kind {
                    diagnostics.push(
                        Diagnostic::new(
                            Severity::Warning,
                            codes::MEASURE_APPROXIMATED,
                            format!(
                                "measure '{}.{}' was exported as its plain aggregate, which adds up every '{}'; the \
                             numbers are exact only for a consumer that groups by '{}' (the non_additive block is \
                             preserved in the COGINITI extension)",
                                entity.name, measure.name, non_additive.dimension, non_additive.dimension
                            ),
                        )
                        .with_dataset(&entity.name)
                        .with_item(&measure.name),
                    );
                }

                let (name, original_name) = match model_scoped {
                    false => declared.claim_metric(entity, &measure.name),
                    true => declared.claim_model_metric(&measure.name, &entity.name),
                };
                if let Some(original) = &original_name {
                    let why = match model_scoped {
                        false => format!(
                            "a field or metric of dataset '{}' already has the name '{original}', compared \
                             without regard to case",
                            entity.name
                        ),
                        true => format!(
                            "metric names are unique in an Ossie model, and measure '{}' holds '{original}'",
                            declared.model.holder(original)
                        ),
                    };
                    diagnostics.push(
                        renamed_on_collision(format!("measure '{}.{original}'", entity.name), &name, why)
                            .with_dataset(&entity.name)
                            .with_item(original),
                    );
                }

                let metric = Metric {
                    name,
                    expression: match measure.is_cumulative() {
                        true => writer.generic_expression(&exported.sql),
                        false => writer.expression(&exported.sql),
                    },
                    description: measure.description.clone(),
                    datatype: Some(ossie_datatype(measure.data_type)),
                    ai_context: synonyms_context(&measure.synonyms),
                    nonportable_extensions: coginiti_extension(CoginitiExtension {
                        v: crate::metadata::ossie::extensions::COGINITI_EXTENSION_VERSION,
                        hidden: measure.hidden.then_some(true),
                        filter: measure.filter.clone(),
                        measure_expr: measure.filter.is_some().then(|| measure.expr.clone()),
                        derived_expr: measure.is_derived().then(|| measure.expr.clone()),
                        cumulative: cumulative_ref(measure),
                        non_additive: non_additive_ref(measure),
                        // a dataset-scoped metric is anchored by where it sits
                        entity: model_scoped.then(|| entity.name.clone()),
                        label: measure.label.clone(),
                        original_name,
                        ..Default::default()
                    }),
                };
                match model_scoped {
                    false => dataset_metrics.entry(entity.name.clone()).or_default().push(metric),
                    true => metrics.push(metric),
                }
            }
        }
    }
    (dataset_metrics, metrics)
}

/// Whether a plain measure's expression or filter names another entity's
/// column, which only a model-scoped metric can reference. A cumulative
/// measure reaches what its base measure does.
fn reaches_another_entity(entity: &Entity, measure: &Measure, dialect: &dyn Dialect) -> bool {
    use crate::sqlparser::ast::visit_expressions;
    let measure = match &measure.kind {
        MeasureKind::Cumulative(cumulative) => entity
            .measures
            .iter()
            .find(|base| base.name == cumulative.base)
            .unwrap_or(measure),
        _ => measure,
    };
    [Some(&measure.expr), measure.filter.as_ref()]
        .into_iter()
        .flatten()
        .filter_map(|sql| parse_expression(sql, dialect).ok())
        .any(|expr| {
            visit_expressions(&expr, |node: &SqlAst::Expr| match node {
                SqlAst::Expr::CompoundIdentifier(parts) if !is_self_qualifier(entity, &parts[0].value) => {
                    ControlFlow::Break(())
                }
                _ => ControlFlow::Continue(()),
            })
            .is_break()
        })
}

/// How metric SQL names a column of an entity.
enum Scope<'d, 'e> {
    /// A dataset-scoped metric of the entity: a field by its bare name, any
    /// other column as `source.column`.
    Dataset,
    /// A model-scoped metric: `dataset.field`, a column no field declares
    /// through the hidden field `declared` allocates for it, on whichever
    /// exported entity the column belongs to.
    Model(&'d mut DeclaredColumns, &'d [&'e Entity]),
}

/// The fields and dataset-scoped metric names of each exported dataset, which
/// share one namespace compared without regard to case, and the hidden fields
/// added so model-scoped SQL, keys and relationships name only fields: one
/// per physical column no field declares, its expression that column.
struct DeclaredColumns {
    /// Per entity: names taken in the dataset namespace, lowercased.
    taken: HashMap<String, HashSet<String>>,
    /// Per entity: `(column, field)` for each hidden field, in allocation
    /// order; the column as SQL, quoted as the layer wrote it.
    added: HashMap<String, Vec<(String, String)>>,
    /// Per `(entity, field)` of a hidden field: what named its column first.
    needed_by: HashMap<(String, String), String>,
    /// What is exporting now, as the hidden field note names it.
    user: String,
    /// `(entity, field)` of each hidden field in allocation order, so the
    /// fields of a measure that is then excluded can be taken back.
    journal: Vec<(String, String)>,
    /// Model-scoped metric names, which must not repeat a dataset-scoped one.
    model: NameRegistry,
    /// Per entity: its measure names, lowercased. A model metric re-imports
    /// as a measure of its entity, so no hidden field may take one.
    measures: HashMap<String, HashSet<String>>,
}

impl DeclaredColumns {
    fn new(exportable: &[&Entity]) -> Self {
        let taken = exportable
            .iter()
            .map(|entity| {
                let names = entity.dimensions.iter().map(|d| d.name.to_lowercase()).collect();
                (entity.name.clone(), names)
            })
            .collect();
        DeclaredColumns {
            taken,
            added: HashMap::new(),
            needed_by: HashMap::new(),
            user: String::new(),
            journal: Vec::new(),
            model: NameRegistry::default(),
            measures: exportable
                .iter()
                .map(|entity| {
                    let names = entity.measures.iter().map(|m| m.name.to_lowercase()).collect();
                    (entity.name.clone(), names)
                })
                .collect(),
        }
    }

    /// Name what the following claims of hidden fields are for.
    fn serve(&mut self, user: String) {
        self.user = user;
    }

    /// The point [`Self::rollback`] returns to.
    fn checkpoint(&self) -> usize {
        self.journal.len()
    }

    /// Take back the hidden fields allocated since `checkpoint`.
    fn rollback(&mut self, checkpoint: usize) {
        while self.journal.len() > checkpoint {
            let (entity, field) = self.journal.pop().expect("journal is longer than the checkpoint");
            self.added.get_mut(&entity).and_then(Vec::pop);
            self.taken(&entity).remove(&field.to_lowercase());
            self.needed_by.remove(&(entity, field));
        }
    }

    fn taken(&mut self, entity: &str) -> &mut HashSet<String> {
        self.taken.entry(entity.to_string()).or_default()
    }

    /// The name of a dataset-scoped metric and, when renamed, the original.
    fn claim_metric(&mut self, entity: &Entity, name: &str) -> (String, Option<String>) {
        let taken = self.taken(&entity.name);
        let mut candidate = name.to_string();
        let mut suffix = 1;
        while !taken.insert(candidate.to_lowercase()) {
            candidate = match suffix {
                1 => format!("{}_{name}", entity.name),
                _ => format!("{}_{name}_{suffix}", entity.name),
            };
            suffix += 1;
        }
        // datasets may share a metric name: the first holds it
        self.model
            .taken
            .entry(candidate.clone())
            .or_insert_with(|| format!("{}.{name}", entity.name));
        let original = (candidate != name).then(|| name.to_string());
        (candidate, original)
    }

    /// The name of a model-scoped metric and, when renamed, the original.
    fn claim_model_metric(&mut self, name: &str, entity_name: &str) -> (String, Option<String>) {
        self.model.claim(name, entity_name)
    }

    /// The field that reads physical `column` of `entity`: a dimension whose
    /// expression is exactly that column, whatever its name, or a hidden
    /// field added for it.
    fn field_for(&mut self, entity: &Entity, column: &SqlAst::Ident) -> String {
        let sql = column.to_string();
        let name = column.value.as_str();
        // a dimension of that name first, then a hidden one, then any: a
        // re-imported hidden field must not get another on the next export
        let reading = || entity.dimensions.iter().filter(|d| d.expr.trim() == sql);
        if let Some(dimension) = reading()
            .find(|d| d.name == name)
            .or_else(|| reading().find(|d| d.hidden))
            .or_else(|| reading().next())
        {
            return dimension.name.clone();
        }
        if let Some((_, field)) = self.added(&entity.name).iter().find(|(c, _)| *c == sql) {
            return field.clone();
        }
        // a field name is an identifier however the column is spelled
        let mut base: String = name
            .chars()
            .map(|c| if c.is_alphanumeric() || c == '_' { c } else { '_' })
            .collect();
        if !base.starts_with(|c: char| c.is_alphabetic() || c == '_') {
            base.insert(0, '_');
        }
        let measures = self.measures.get(&entity.name).cloned().unwrap_or_default();
        let taken = self.taken(&entity.name);
        let mut candidate = base.clone();
        let mut suffix = 1;
        while measures.contains(&candidate.to_lowercase()) || !taken.insert(candidate.to_lowercase()) {
            candidate = match suffix {
                1 => format!("{base}_column"),
                _ => format!("{base}_column_{suffix}"),
            };
            suffix += 1;
        }
        self.added
            .entry(entity.name.clone())
            .or_default()
            .push((sql, candidate.clone()));
        self.needed_by
            .insert((entity.name.clone(), candidate.clone()), self.user.clone());
        self.journal.push((entity.name.clone(), candidate.clone()));
        candidate
    }

    /// The field a key or join column names: a dimension of that name, which
    /// smdl resolves first, else the column through [`Self::field_for`],
    /// quoted as the layer wrote it.
    fn named_field(&mut self, entity: &Entity, column: &SqlAst::Ident) -> String {
        match entity.dimensions.iter().any(|d| d.name == column.value) {
            true => column.value.clone(),
            false => self.field_for(entity, column),
        }
    }

    fn added(&self, entity: &str) -> &[(String, String)] {
        self.added.get(entity).map(Vec::as_slice).unwrap_or_default()
    }

    /// One note per hidden field: the document holds a field the layer has
    /// not, and re-import brings it back as a hidden dimension.
    fn report(&self, diagnostics: &mut Vec<Diagnostic>) {
        let mut entities: Vec<&String> = self.added.keys().collect();
        entities.sort();
        for entity in entities {
            for (column, field) in &self.added[entity] {
                let user = &self.needed_by[&(entity.clone(), field.clone())];
                diagnostics.push(
                    Diagnostic::new(
                        Severity::Info,
                        codes::HIDDEN_FIELD_ADDED,
                        format!(
                            "column '{entity}.{column}' is not a field of the layer; {user} reads it, and an \
                             Ossie model metric, key or relationship can name only a field, so it was exported \
                             as the hidden field '{field}'"
                        ),
                    )
                    .with_dataset(entity)
                    .with_item(field),
                );
            }
        }
    }
}

/// The dialect expressions parse with, and a placeholder stem occurring
/// nowhere in the layer's own text. Splices go back textually, so a stem the
/// author already used would rewrite their name instead of the placeholder.
struct Splicer<'a> {
    dialect: &'a dyn Dialect,
    stem: String,
}

impl<'a> Splicer<'a> {
    fn new(exportable: &[&Entity], dialect: &'a dyn Dialect) -> Self {
        let mut stem = "__smdl_ref_".to_string();
        let collides = |stem: &str| {
            exportable.iter().any(|entity| {
                entity.name.contains(stem)
                    || entity
                        .dimensions
                        .iter()
                        .any(|d| d.expr.contains(stem) || d.name.contains(stem))
                    || entity.measures.iter().any(|m| {
                        m.expr.contains(stem)
                            || m.name.contains(stem)
                            || m.filter.as_deref().is_some_and(|f| f.contains(stem))
                    })
            })
        };
        while collides(&stem) {
            stem.push('_');
        }
        Splicer { dialect, stem }
    }

    fn placeholder(&self, index: usize) -> String {
        format!("{}{index}__", self.stem)
    }
}

/// The Ossie expression of one measure.
struct ExportedExpression {
    sql: String,
    /// The SQL spans more than one dataset: a derived measure with a leaf on
    /// another entity. Exact only for a consumer that aggregates each leaf at
    /// its own grain, which is what the engine does and Ossie cannot say.
    approximated: bool,
}

/// Build the Ossie SQL for a measure: the aggregate call of a plain measure,
/// the standalone expansion of a derived one, or the window of a cumulative
/// one. `Err` carries the exclusion reason for the diagnostic.
fn export_expression(
    exportable: &[&Entity],
    entity: &Entity,
    measure: &Measure,
    splicer: &Splicer<'_>,
    declared: &mut DeclaredColumns,
    model_scoped: bool,
) -> Result<ExportedExpression, String> {
    if measure.is_derived() {
        let mut chain = Vec::new();
        return derived_expression(exportable, entity, measure, splicer, declared, &mut chain)
            .map_err(|detail| format!("measure '{}.{}' was excluded: {}", entity.name, measure.name, detail));
    }
    let mut scope = match model_scoped {
        false => Scope::Dataset,
        true => Scope::Model(declared, exportable),
    };
    if let MeasureKind::Cumulative(cumulative) = &measure.kind {
        return cumulative_expression(entity, cumulative, splicer, &mut scope)
            .map(|sql| ExportedExpression {
                sql,
                approximated: false,
            })
            .map_err(|detail| format!("measure '{}.{}' was excluded: {}", entity.name, measure.name, detail));
    }
    match metric_expression(entity, measure, splicer, &mut scope) {
        Ok(Some(sql)) => Ok(ExportedExpression {
            sql,
            approximated: false,
        }),
        Ok(None) => Err(format!(
            "measure '{}.{}' was excluded: it uses a custom aggregation; Ossie has no portable form for it",
            entity.name, measure.name
        )),
        Err(detail) => Err(format!(
            "measure '{}.{}' was excluded: {}",
            entity.name, measure.name, detail
        )),
    }
}

/// The window a cumulative measure runs over its base measure's aggregate, as
/// the engine plans it. The engine also partitions by the query's other GROUP BY keys,
/// which one expression cannot say. The text is generic SQL: `DATE_TRUNC`
/// starts each period, and an `INTERVAL` of days, months or years sizes a
/// rolling frame.
fn cumulative_expression(
    entity: &Entity,
    cumulative: &CumulativeMeasure,
    splicer: &Splicer<'_>,
    scope: &mut Scope<'_, '_>,
) -> Result<String, String> {
    let base = entity
        .measures
        .iter()
        .find(|measure| measure.name == cumulative.base)
        .ok_or_else(|| format!("its base measure '{}' is not a measure of the entity", cumulative.base))?;
    let base_sql = match metric_expression(entity, base, splicer, scope) {
        Ok(Some(sql)) => sql,
        Ok(None) => return Err(format!("its base measure '{}' has no Ossie form", base.name)),
        Err(detail) => return Err(format!("its base measure '{}' was excluded: {detail}", base.name)),
    };
    let time = entity
        .dimensions
        .iter()
        .find(|dimension| dimension.name == cumulative.time_dimension)
        .ok_or_else(|| {
            format!(
                "its time dimension '{}' is not a dimension of the entity",
                cumulative.time_dimension
            )
        })?;
    let time_sql = match scope {
        Scope::Dataset => qualifier(&time.name).to_string(),
        Scope::Model(..) => format!("{}.{}", qualifier(&entity.name), qualifier(&time.name)),
    };
    let window = match cumulative.frame {
        CumulativeFrame::Rolling { count, unit } => format!(
            "ORDER BY {time_sql} RANGE BETWEEN {} PRECEDING AND CURRENT ROW",
            interval_sql(count, unit)
        ),
        CumulativeFrame::ToDate(grain) => {
            let partition = grain
                .date_trunc_unit()
                .map(|unit| format!("PARTITION BY DATE_TRUNC('{unit}', {time_sql}) "))
                .unwrap_or_default();
            format!("{partition}ORDER BY {time_sql} ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW")
        }
    };
    Ok(format!("SUM({base_sql}) OVER ({window})"))
}

/// A rolling frame's size as an SQL interval. SQL has no week or quarter
/// interval field, so a week is written as 7 days and a quarter as 3 months.
fn interval_sql(count: u32, unit: CumulativeUnit) -> String {
    let count = u64::from(count);
    let (amount, field) = match unit {
        CumulativeUnit::Day => (count, "DAY"),
        CumulativeUnit::Week => (count * 7, "DAY"),
        CumulativeUnit::Month => (count, "MONTH"),
        CumulativeUnit::Quarter => (count * 3, "MONTH"),
        CumulativeUnit::Year => (count, "YEAR"),
    };
    format!("INTERVAL '{amount}' {field}")
}

/// The smdl fields of a cumulative measure for the COGINITI extension.
fn cumulative_ref(measure: &Measure) -> Option<CumulativeRef> {
    let MeasureKind::Cumulative(cumulative) = &measure.kind else {
        return None;
    };
    let (window, grain_to_date) = match cumulative.frame {
        CumulativeFrame::Rolling { count, unit } => (Some(unit.window(count)), None),
        CumulativeFrame::ToDate(grain) => (None, Some(grain.as_str().to_string())),
    };
    Some(CumulativeRef {
        base: cumulative.base.clone(),
        window,
        grain_to_date,
        time_dimension: cumulative.time_dimension.clone(),
    })
}

/// The `non_additive` block of a measure for the COGINITI extension.
fn non_additive_ref(measure: &Measure) -> Option<NonAdditiveRef> {
    let MeasureKind::NonAdditive(non_additive) = &measure.kind else {
        return None;
    };
    Some(NonAdditiveRef {
        dimension: non_additive.dimension.clone(),
        window_choice: non_additive.window_choice.as_str().to_string(),
        window_groupings: non_additive.window_groupings.clone(),
    })
}

/// Expand a derived measure into standalone aggregate SQL: each measure
/// reference becomes that measure's exported aggregate (a derived leaf expands
/// recursively), each dimension reference becomes its field `dataset.field`,
/// and each remaining column becomes the field that reads it. This is the engine's own rule set for derived
/// measures, so the SQL is exact whenever every leaf sits on the
/// host. `chain` is the derivation path from the measure being exported down
/// to this one: it drives the circularity check and names the hops in an
/// error. `Err` carries the bare detail; the caller prefixes the measure.
fn derived_expression(
    exportable: &[&Entity],
    host: &Entity,
    measure: &Measure,
    splicer: &Splicer<'_>,
    declared: &mut DeclaredColumns,
    chain: &mut Vec<String>,
) -> Result<ExportedExpression, String> {
    let key = format!("{}.{}", host.name, measure.name);
    if chain.contains(&key) {
        // Not pushed: an unbalanced push would make the caller's `pop` take
        // this frame instead of its own.
        return Err(format!("its derivation is circular ({} -> {key})", chain.join(" -> ")));
    }
    chain.push(key);
    let result = if measure.filter.is_some() {
        Err(through(chain, "a derived measure cannot carry a filter".to_string()))
    } else {
        expand_derived(exportable, host, measure, splicer, declared, chain)
    };
    chain.pop();
    result
}

/// Prefix an error found while expanding a nested derived measure with the
/// hops below the measure being exported, so a failure two levels down still
/// names the path that reached it. A failure in the exported measure's own
/// formula has no hops and passes through unchanged.
fn through(chain: &[String], detail: String) -> String {
    match &chain[1..] {
        [] => detail,
        hops => format!("through {}, {}", hops.join(" -> "), detail),
    }
}

fn expand_derived(
    exportable: &[&Entity],
    host: &Entity,
    measure: &Measure,
    splicer: &Splicer<'_>,
    declared: &mut DeclaredColumns,
    chain: &mut Vec<String>,
) -> Result<ExportedExpression, String> {
    use crate::sqlparser::ast::visit_expressions_mut;
    let dialect = splicer.dialect;

    let mut expr = parse_expression(&measure.expr, dialect)
        .map_err(|error| through(chain, format!("expression does not parse: {error}")))?;

    // Logical references are swapped for placeholders during the walk and
    // spliced in afterwards as text, so the walk never descends into an
    // expansion and re-resolves the physical columns it contains.
    let mut splices: Vec<(String, String)> = Vec::new();
    let mut approximated = false;
    let mut failure: Option<String> = None;
    let _ = visit_expressions_mut(&mut expr, |node: &mut SqlAst::Expr| {
        let (owner, column) = match node {
            SqlAst::Expr::Identifier(ident) => (host, ident.clone()),
            // `<host>.<field>` is logical, like the bare name; only another
            // entity's qualifier crosses a dataset.
            SqlAst::Expr::CompoundIdentifier(parts) if parts.len() == 2 && is_self_qualifier(host, &parts[0].value) => {
                (host, parts[1].clone())
            }
            SqlAst::Expr::CompoundIdentifier(parts) if parts.len() == 2 => {
                match exportable.iter().find(|entity| entity.name == parts[0].value) {
                    Some(other) => {
                        approximated = true;
                        (*other, parts[1].clone())
                    }
                    None => {
                        failure = Some(through(
                            chain,
                            format!(
                                "it references '{}.{}', and entity '{}' is not exported",
                                parts[0].value, parts[1].value, parts[0].value
                            ),
                        ));
                        return ControlFlow::Break(());
                    }
                }
            }
            _ => return ControlFlow::Continue(()),
        };
        let name = column.value.clone();
        let local = std::ptr::eq(owner, host);
        // the measure being defined is excluded from lookup and resolves physically
        let defining = local && name == measure.name;
        let field = |field: &str| SqlAst::Expr::CompoundIdentifier(vec![qualifier(&owner.name), qualifier(field)]);
        if !defining && owner.dimensions.iter().any(|d| d.name == name) {
            *node = field(&name);
            return ControlFlow::Continue(());
        }
        let leaf = (!defining)
            .then(|| owner.measures.iter().find(|m| m.name == name))
            .flatten();
        match leaf.map(|leaf| leaf_sql(exportable, owner, leaf, splicer, declared, chain)) {
            Some(Ok(leaf)) => {
                approximated |= leaf.approximated;
                let placeholder = splicer.placeholder(splices.len());
                *node = SqlAst::Expr::Identifier(SqlAst::Ident::new(placeholder.clone()));
                splices.push((placeholder, leaf.sql));
            }
            Some(Err(reason)) => {
                failure = Some(reason);
                return ControlFlow::Break(());
            }
            // a physical column of the host or of another entity
            None => *node = field(&declared.field_for(owner, &column)),
        }
        ControlFlow::Continue(())
    });
    if let Some(reason) = failure {
        return Err(reason);
    }

    let mut sql = expr.to_string();
    for (placeholder, replacement) in &splices {
        sql = sql.replace(placeholder, replacement);
    }
    Ok(ExportedExpression { sql, approximated })
}

/// The SQL a derived measure splices in for one referenced measure: the
/// aggregate call of a plain leaf (atomic, no parentheses needed), or the
/// parenthesised expansion of a derived leaf. A derived leaf's error already
/// names its path; a plain leaf's error is placed on the path here.
fn leaf_sql(
    exportable: &[&Entity],
    owner: &Entity,
    leaf: &Measure,
    splicer: &Splicer<'_>,
    declared: &mut DeclaredColumns,
    chain: &mut Vec<String>,
) -> Result<ExportedExpression, String> {
    if leaf.is_derived() {
        return derived_expression(exportable, owner, leaf, splicer, declared, chain).map(|inner| ExportedExpression {
            sql: format!("({})", inner.sql),
            approximated: inner.approximated,
        });
    }
    if leaf.is_cumulative() {
        return Err(through(
            chain,
            format!(
                "it references cumulative measure '{}.{}', which a derived measure cannot use",
                owner.name, leaf.name
            ),
        ));
    }
    if let MeasureKind::NonAdditive(non_additive) = &leaf.kind {
        return Err(through(
            chain,
            format!(
                "it references non-additive measure '{}.{}', whose plain aggregate would add up every '{}'",
                owner.name, leaf.name, non_additive.dimension
            ),
        ));
    }
    match metric_expression(owner, leaf, splicer, &mut Scope::Model(declared, exportable)) {
        Ok(Some(sql)) => Ok(ExportedExpression {
            sql,
            approximated: false,
        }),
        Ok(None) => Err(through(
            chain,
            format!(
                "it references measure '{}.{}', which uses a custom aggregation",
                owner.name, leaf.name
            ),
        )),
        Err(detail) => Err(through(
            chain,
            format!(
                "referenced measure '{}.{}' was excluded: {}",
                owner.name, leaf.name, detail
            ),
        )),
    }
}

/// The aggregate SQL of a plain measure, its columns named as `scope` says.
/// `Ok(None)` means the shape is not exportable; `Err` carries the bare
/// detail, which the caller prefixes.
fn metric_expression(
    entity: &Entity,
    measure: &Measure,
    splicer: &Splicer<'_>,
    scope: &mut Scope<'_, '_>,
) -> Result<Option<String>, String> {
    let dialect = splicer.dialect;
    // Derived and cumulative measures have no aggregation: callers expand them themselves.
    let Some(aggregation) = measure.aggregation_type() else {
        return Ok(None);
    };
    let aggregate = match aggregation {
        AggregationType::Sum => "SUM",
        AggregationType::Count => "COUNT",
        AggregationType::Avg => "AVG",
        AggregationType::Min => "MIN",
        AggregationType::Max => "MAX",
        AggregationType::CountDistinct => "COUNT",
        AggregationType::Median => "MEDIAN",
        AggregationType::Custom => return Ok(None),
    };

    let mut expr =
        parse_expression(&measure.expr, dialect).map_err(|error| format!("expression does not parse: {error}"))?;
    let expr = row_level_sql(&mut expr, entity, &measure.name, scope);

    // A filter folds into the aggregate as CASE WHEN — exact for every
    // aggregation type here, since SQL aggregates ignore NULLs. The
    // original shape rides in the COGINITI extension for re-import.
    let inner = match &measure.filter {
        Some(filter_sql) => {
            let mut filter =
                parse_expression(filter_sql, dialect).map_err(|error| format!("filter does not parse: {error}"))?;
            let filter = row_level_sql(&mut filter, entity, &measure.name, scope);
            format!("CASE WHEN {filter} THEN {expr} END")
        }
        None => expr,
    };
    Ok(Some(match aggregation {
        AggregationType::CountDistinct => format!("{aggregate}(DISTINCT {inner})"),
        _ => format!("{aggregate}({inner})"),
    }))
}

/// Whether a qualifier names the entity itself, by entity or table name.
/// Matches `identifier_resolver::is_self_qualifier`, which then resolves the
/// field logically: `orders.revenue` is the measure, not a column.
fn is_self_qualifier(entity: &Entity, qualifier: &str) -> bool {
    qualifier == entity.name || entity.table_name() == Some(qualifier)
}

/// Quote a name that is not a bare SQL identifier. Hand-authored `.smdl` can
/// carry one; the smdl loader never checked, and splicing it raw would emit
/// SQL no consumer can parse.
fn qualifier(name: &str) -> SqlAst::Ident {
    let mut chars = name.chars();
    let bare = match chars.next() {
        Some(first) => (first.is_alphabetic() || first == '_') && chars.all(|c| c.is_alphanumeric() || c == '_'),
        None => false,
    };
    match bare {
        true => SqlAst::Ident::new(name),
        false => SqlAst::Ident::with_quote('"', name),
    }
}

/// Name the columns of a row-level expression as the engine resolves them
/// (the SMDL identifier resolution rules): a bare identifier naming a
/// dimension other than `defining` is that dimension's field; every other one
/// is a physical column. Measures are not looked up, having no aggregate at
/// row level. Another entity's column (model scope only) resolves the same
/// way on that entity, except that nothing there is being defined.
fn row_level_sql(expr: &mut SqlAst::Expr, entity: &Entity, defining: &str, scope: &mut Scope<'_, '_>) -> String {
    use crate::sqlparser::ast::visit_expressions_mut;
    let _ = visit_expressions_mut(expr, |node: &mut SqlAst::Expr| {
        let (owner, column) = match node {
            SqlAst::Expr::Identifier(ident) => (entity, ident.clone()),
            // `<entity>.<field>` and `<table>.<field>` are logical too
            SqlAst::Expr::CompoundIdentifier(parts)
                if parts.len() == 2 && is_self_qualifier(entity, &parts[0].value) =>
            {
                (entity, parts[1].clone())
            }
            SqlAst::Expr::CompoundIdentifier(parts) if parts.len() == 2 => match &scope {
                Scope::Model(_, exportable) => match exportable.iter().find(|e| e.name == parts[0].value) {
                    Some(other) => (*other, parts[1].clone()),
                    None => return ControlFlow::<()>::Continue(()),
                },
                Scope::Dataset => return ControlFlow::Continue(()),
            },
            _ => return ControlFlow::Continue(()),
        };
        let name = column.value.clone();
        // the field being defined is excluded from lookup and resolves physically
        let defined = std::ptr::eq(owner, entity) && name == defining;
        let field = (!defined && owner.dimensions.iter().any(|d| d.name == name)).then(|| name.clone());
        *node = match (&mut *scope, field) {
            (Scope::Dataset, Some(field)) => SqlAst::Expr::Identifier(qualifier(&field)),
            (Scope::Dataset, None) => SqlAst::Expr::CompoundIdentifier(vec![SqlAst::Ident::new("source"), column]),
            (Scope::Model(declared, _), field) => {
                let field = field.unwrap_or_else(|| declared.field_for(owner, &column));
                SqlAst::Expr::CompoundIdentifier(vec![qualifier(&owner.name), qualifier(&field)])
            }
        };
        ControlFlow::Continue(())
    });
    expr.to_string()
}

// ---------------------------------------------------------------------------
// Relationships
// ---------------------------------------------------------------------------

fn export_relationships(
    metadata: &Metadata,
    excluded_entities: &HashSet<&str>,
    dialect: &dyn Dialect,
    declared: &mut DeclaredColumns,
    counts: &mut ExportCounts,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<OssieRelationship> {
    let mut relationships: Vec<OssieRelationship> = Vec::new();
    let mut names = NameRegistry::default();

    for entity in &metadata.entities {
        for relationship in &entity.relationships {
            let mut exclude = |reason: String| {
                counts.excluded_relationship_count += 1;
                diagnostics.push(
                    Diagnostic::new(Severity::Warning, codes::RELATIONSHIP_EXCLUDED, reason)
                        .with_dataset(&entity.name)
                        .with_item(&relationship.name),
                );
            };

            let mut missing: Vec<&str> = [&relationship.from_entity, &relationship.to_entity]
                .into_iter()
                .map(String::as_str)
                .filter(|endpoint| excluded_entities.contains(endpoint))
                .collect();
            missing.dedup();
            if !missing.is_empty() {
                exclude(format!(
                    "relationship '{}.{}' was excluded: entity '{}' is not exported",
                    entity.name,
                    relationship.name,
                    missing.join("', '")
                ));
                continue;
            }

            let (pairs, residual) = match equality_pairs(
                &relationship.expr,
                &relationship.from_entity,
                &relationship.to_entity,
                dialect,
            ) {
                Ok(partitioned) => partitioned,
                Err(reason) => {
                    exclude(format!(
                        "relationship '{}.{}' was excluded: {}",
                        entity.name, relationship.name, reason
                    ));
                    continue;
                }
            };
            if pairs.is_empty() {
                exclude(format!(
                    "relationship '{}.{}' was excluded: its join expression has no '{}.x = {}.y' \
                     equality, so Ossie's column arrays cannot carry it",
                    entity.name, relationship.name, relationship.from_entity, relationship.to_entity
                ));
                continue;
            }
            if residual {
                diagnostics.push(
                    Diagnostic::new(
                        Severity::Warning,
                        codes::RELATIONSHIP_APPROXIMATED,
                        format!(
                            "relationship '{}.{}' was exported with its equality core only; the full \
                             join predicate is preserved in the COGINITI extension",
                            entity.name, relationship.name
                        ),
                    )
                    .with_dataset(&entity.name)
                    .with_item(&relationship.name),
                );
            }

            let (name, original_name) = names.claim(&relationship.name, &entity.name);
            if let Some(original) = &original_name {
                let why = format!(
                    "relationship names are unique in an Ossie model, and relationship '{}' holds '{original}'",
                    names.holder(original)
                );
                diagnostics.push(
                    renamed_on_collision(format!("relationship '{}.{original}'", entity.name), &name, why)
                        .with_dataset(&entity.name)
                        .with_item(original),
                );
            }

            // Ossie relationships are many-side → one-side. one_to_many is
            // exported inverted, with the original orientation recorded so
            // import can restore it. one_to_one keeps its declared
            // orientation and records its type — 1:1 is a special case of
            // N:1, so a consumer treating it as many-to-one introduces no
            // fan-out.
            let inverted = relationship.join_type == crate::metadata::JoinType::OneToMany;
            let recorded_join_type = if inverted {
                Some("one_to_many".to_string())
            } else if relationship.join_type == crate::metadata::JoinType::OneToOne {
                Some("one_to_one".to_string())
            } else {
                None
            };
            let (from, to, columns): (&str, &str, Vec<(SqlAst::Ident, SqlAst::Ident)>) = if inverted {
                (
                    &relationship.to_entity,
                    &relationship.from_entity,
                    pairs.into_iter().map(|(from_col, to_col)| (to_col, from_col)).collect(),
                )
            } else {
                (&relationship.from_entity, &relationship.to_entity, pairs)
            };

            // The column arrays name fields; smdl also joins on an undeclared
            // physical column, which gets a hidden field.
            let endpoint = |name: &str| {
                *metadata
                    .entities
                    .iter()
                    .find(|entity| entity.name == name)
                    .as_ref()
                    .expect("endpoints are exported entities")
            };
            declared.serve(format!("relationship '{}.{}'", entity.name, relationship.name));
            let columns: Vec<(String, String)> = columns
                .into_iter()
                .map(|(from_column, to_column)| {
                    (
                        declared.named_field(endpoint(from), &from_column),
                        declared.named_field(endpoint(to), &to_column),
                    )
                })
                .collect();
            // The stash restores the full predicate only when every column it
            // names is a field on re-import: name its columns as the arrays do.
            let join_expr = residual.then(|| {
                let mut expr = parse_expression(&relationship.expr, dialect).expect("the join expression parsed above");
                let _ = SqlAst::visit_expressions_mut(&mut expr, |node: &mut SqlAst::Expr| {
                    if let SqlAst::Expr::CompoundIdentifier(parts) = node {
                        let endpoint_name = parts[0].value.clone();
                        let is_endpoint =
                            endpoint_name == relationship.from_entity || endpoint_name == relationship.to_entity;
                        if parts.len() == 2 && is_endpoint {
                            parts[1] = qualifier(&declared.named_field(endpoint(&endpoint_name), &parts[1]));
                        }
                    }
                    ControlFlow::<()>::Continue(())
                });
                expr.to_string()
            });

            relationships.push(OssieRelationship {
                name,
                from: from.to_string(),
                to: to.to_string(),
                from_columns: columns.iter().map(|(c, _)| c.clone()).collect(),
                to_columns: columns.iter().map(|(_, c)| c.clone()).collect(),
                // `from` is the many side of an inverted one_to_many, so only
                // one_to_one departs from the default.
                cardinality: (relationship.join_type == crate::metadata::JoinType::OneToOne)
                    .then_some(Cardinality::OneToOne),
                ai_context: None,
                nonportable_extensions: coginiti_extension(CoginitiExtension {
                    v: crate::metadata::ossie::extensions::COGINITI_EXTENSION_VERSION,
                    join_type: recorded_join_type,
                    join_expr,
                    label: relationship.label.clone(),
                    original_name,
                    ..Default::default()
                }),
            });
        }
    }
    relationships
}

/// Partition a join expression into its `(from_column, to_column)`
/// equality core — the conjuncts of shape `a.x = b.y` between exactly the
/// two endpoint entities, representable in Ossie's column arrays — and a
/// flag for a residual: any other conjunct (a filter, a null guard, a
/// non-equality comparison, an equality touching a third entity). Only a
/// parse failure is an error.
fn equality_pairs(
    expr_sql: &str,
    from_entity: &str,
    to_entity: &str,
    dialect: &dyn Dialect,
) -> Result<(Vec<(SqlAst::Ident, SqlAst::Ident)>, bool), String> {
    let expr =
        parse_expression(expr_sql, dialect).map_err(|error| format!("join expression does not parse: {error}"))?;
    let mut pairs = Vec::new();
    let mut residual = false;
    collect_equalities(&expr, from_entity, to_entity, &mut pairs, &mut residual);
    Ok((pairs, residual))
}

fn collect_equalities(
    expr: &SqlAst::Expr,
    from_entity: &str,
    to_entity: &str,
    pairs: &mut Vec<(SqlAst::Ident, SqlAst::Ident)>,
    residual: &mut bool,
) {
    match expr {
        SqlAst::Expr::Nested(inner) => collect_equalities(inner, from_entity, to_entity, pairs, residual),
        SqlAst::Expr::BinaryOp {
            left,
            op: SqlAst::BinaryOperator::And,
            right,
        } => {
            collect_equalities(left, from_entity, to_entity, pairs, residual);
            collect_equalities(right, from_entity, to_entity, pairs, residual);
        }
        SqlAst::Expr::BinaryOp {
            left,
            op: SqlAst::BinaryOperator::Eq,
            right,
        } => match (qualified_column(left), qualified_column(right)) {
            (Some(left), Some(right)) if left.0.value == from_entity && right.0.value == to_entity => {
                pairs.push((left.1, right.1));
            }
            (Some(left), Some(right)) if left.0.value == to_entity && right.0.value == from_entity => {
                pairs.push((right.1, left.1));
            }
            _ => *residual = true,
        },
        _ => *residual = true,
    }
}

/// `entity.column`, the column kept with its quoting.
fn qualified_column(expr: &SqlAst::Expr) -> Option<(SqlAst::Ident, SqlAst::Ident)> {
    match expr {
        SqlAst::Expr::CompoundIdentifier(parts) if parts.len() == 2 => Some((parts[0].clone(), parts[1].clone())),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Model-global name claims: originals win, collisions get qualified with
/// the entity name (and a numeric suffix as a last resort).
#[derive(Default)]
struct NameRegistry {
    /// Each name taken, and `entity.item` of what took it.
    taken: HashMap<String, String>,
}

impl NameRegistry {
    /// Returns the exported name and, when renamed, the original.
    fn claim(&mut self, name: &str, entity_name: &str) -> (String, Option<String>) {
        let holder = format!("{entity_name}.{name}");
        let mut candidate = name.to_string();
        let mut suffix = 1;
        while self.taken.contains_key(&candidate) {
            candidate = match suffix {
                1 => format!("{entity_name}_{name}"),
                _ => format!("{entity_name}_{name}_{suffix}"),
            };
            suffix += 1;
        }
        self.taken.insert(candidate.clone(), holder);
        let original = (candidate != name).then(|| name.to_string());
        (candidate, original)
    }

    /// `entity.item` of what holds `name`.
    fn holder(&self, name: &str) -> &str {
        self.taken.get(name).map(String::as_str).unwrap_or_default()
    }
}

/// The note on an item exported under another name: why, and that re-import
/// restores the original from the COGINITI extension.
fn renamed_on_collision(subject: String, exported: &str, why: String) -> Diagnostic {
    Diagnostic::new(
        Severity::Info,
        codes::RENAMED_ON_COLLISION,
        format!(
            "{subject} was exported as '{exported}': {why}; re-import restores the original name from the \
             COGINITI extension"
        ),
    )
}

/// The Ossie `source` of a table-backed entity. An entity without
/// `schema_name` stays a bare table name on purpose: the engine scans it bare
/// too (`physical_table_reference`), so it binds to the connection's default
/// schema, not to the layer's planning schema, which is a fixed placeholder.
fn physical_source(schema_name: Option<&str>, table_name: &str) -> String {
    match schema_name {
        Some(schema) => format!("{schema}.{table_name}"),
        None => table_name.to_string(),
    }
}

/// The `source` of a table entity: the dotted string when import reads it
/// back as the same schema and table, the structured form otherwise, such
/// as for `public` + `orders.v2` or a name with a space. A consumer that
/// reads string sources only refuses the structured form, so it is written
/// only where the string would name another table. Two cases keep the
/// string, and the round-trip check in [`export_model`] warns about them:
/// a schema `database.schema`, which import splits into a database it
/// checks and a schema, and a blank name, which import refuses or reads as
/// a query.
fn table_source(schema_name: Option<&str>, table_name: &str) -> Source {
    use crate::metadata::ossie::import::{classify_source, SourceKind};
    let text = physical_source(schema_name, table_name);
    let keep_text = match classify_source(&text) {
        SourceKind::Table {
            database: None,
            schema,
            table,
        } => schema.as_deref() == schema_name && table == table_name,
        SourceKind::Table {
            database: Some(database),
            schema: Some(schema),
            table,
        } => schema_name == Some(format!("{database}.{schema}").as_str()) && table == table_name,
        _ => false,
    };
    let blank = schema_name.is_some_and(|schema| schema.trim().is_empty()) || table_name.trim().is_empty();
    if keep_text || blank {
        Source::Text(text)
    } else {
        Source::Structured(StructuredSource::Table {
            identifier: schema_name
                .into_iter()
                .chain([table_name])
                .map(str::to_string)
                .collect(),
        })
    }
}

/// Writes the expressions of one layer: labeled with the platform's dialect
/// token ([`preferred_dialect`](crate::metadata::ossie::import::preferred_dialect)),
/// ANSI_SQL the only slot for a platform without one, and parsed with the
/// platform's own dialect for the portable form.
struct ExpressionWriter<'d> {
    label: OssieDialect,
    dialect: &'d dyn Dialect,
}

impl ExpressionWriter<'_> {
    fn expression(&self, expr: &str) -> Expression {
        let mut dialects = vec![DialectExpression {
            dialect: self.label,
            expression: expr.to_string(),
        }];
        if self.label != OssieDialect::AnsiSql {
            // The same SQL rides in the ANSI_SQL slot as the documented
            // approximation — without it, a platform-labeled document would
            // import empty on every other platform.
            dialects.push(DialectExpression {
                dialect: OssieDialect::AnsiSql,
                expression: expr.to_string(),
            });
        }
        Expression {
            sql: crate::metadata::ossie::portable::portable_sql(expr, self.dialect),
            nonportable_dialects: dialects,
        }
    }

    /// Generic SQL, the same on every platform, such as the window of a
    /// cumulative measure: the platform's own slot would claim it as that
    /// platform's syntax, and no window is portable.
    fn generic_expression(&self, expr: &str) -> Expression {
        Expression {
            sql: None,
            nonportable_dialects: vec![DialectExpression {
                dialect: OssieDialect::AnsiSql,
                expression: expr.to_string(),
            }],
        }
    }
}

fn synonyms_context(synonyms: &[String]) -> Option<AiContext> {
    (!synonyms.is_empty()).then(|| {
        AiContext::Structured(StructuredAiContext {
            instructions: None,
            synonyms: synonyms.to_vec(),
            examples: Vec::new(),
        })
    })
}

/// Serialize the extension payload; returns an empty list when the
/// payload carries nothing beyond its version.
fn coginiti_extension(extension: CoginitiExtension) -> Vec<NonportableExtension> {
    if extension.is_empty() {
        return Vec::new();
    }
    vec![NonportableExtension {
        vendor_name: COGINITI_VENDOR.to_string(),
        data: serde_json::to_value(&extension).expect("extension payload serializes"),
    }]
}

fn ossie_datatype(data_type: DataType) -> OssieDataType {
    match data_type {
        DataType::Text => OssieDataType::String,
        DataType::Integer => OssieDataType::Integer,
        DataType::Float | DataType::Number => OssieDataType::Float,
        DataType::Decimal => OssieDataType::Decimal,
        DataType::Date => OssieDataType::Date,
        // The tz distinction is not modeled in .smdl.
        DataType::Datetime => OssieDataType::DateTime,
        DataType::Boolean => OssieDataType::Boolean,
    }
}

/// Converter bug guard: the produced document must validate against the
/// vendored schema for the version it declares.
fn validate_output(yaml: &str) -> Result<(), ExportFailure> {
    let json: serde_json::Value = serde_yaml_bw::from_str(yaml).map_err(|error| {
        ExportFailure::new(
            ExportFailureStage::OutputValidation,
            format!("internal error: the generated document does not read back as YAML: {error}"),
        )
    })?;
    schema::validate(&json).map_err(|error| {
        // The first few only: a message can embed the instance that failed.
        let detail = match &error {
            schema::SchemaError::Violations { violations, .. } => violations
                .iter()
                .take(5)
                .map(|violation| format!("{}: {}", violation.instance_path, violation.message))
                .collect::<Vec<_>>()
                .join("; "),
            other => format!("{other:?}"),
        };
        ExportFailure::new(
            ExportFailureStage::OutputValidation,
            format!("internal error: generated document failed schema self-validation: {detail}"),
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::ossie::import::{import, ImportOptions};
    use crate::metadata::{
        CumulativeGrain, DimensionBuilder, EntityBuilder, JoinType, MeasureBuilder, MetadataBuilder,
        RelationshipBuilder, WindowChoice,
    };
    use crate::sqlparser::dialect::GenericDialect;

    /// The COGINITI payload of the first exported relationship.
    fn relationship_payload(yaml: &str) -> serde_json::Value {
        let doc: serde_json::Value = serde_yaml_bw::from_str(yaml).unwrap();
        doc["relationships"][0]["nonportable_extensions"][0]["data"].clone()
    }

    fn sales_metadata() -> Metadata {
        MetadataBuilder::new()
            .catalog("sales_layer")
            .platform("test")
            .entity(
                EntityBuilder::new("orders")
                    .schema_name("public")
                    .table_name("orders")
                    .primary_key(["order_id"])
                    .label("Orders")
                    .description("Order transactions")
                    .synonyms(["purchases"])
                    .dimension(
                        DimensionBuilder::new("order_id")
                            .data_type(DataType::Integer)
                            .expr("order_id")
                            .build(),
                    )
                    .dimension(
                        DimensionBuilder::new("customer_id")
                            .data_type(DataType::Integer)
                            .expr("customer_id")
                            .build(),
                    )
                    .dimension(
                        DimensionBuilder::new("is_large")
                            .data_type(DataType::Boolean)
                            .expr("amount > 100")
                            .hidden(true)
                            .build(),
                    )
                    .measure(
                        MeasureBuilder::new("total_amount")
                            .data_type(DataType::Decimal)
                            .aggregation_type(AggregationType::Sum)
                            .expr("amount")
                            .label("Total Amount")
                            .description("Sum of order amounts")
                            .build(),
                    )
                    .measure(
                        MeasureBuilder::new("customer_count")
                            .data_type(DataType::Integer)
                            .aggregation_type(AggregationType::CountDistinct)
                            .expr("customer_id")
                            .build(),
                    )
                    .relationship(
                        RelationshipBuilder::new("customer")
                            .join_type(JoinType::ManyToOne)
                            .expr("orders.customer_id = customers.id")
                            .from_entity("orders")
                            .to_entity("customers")
                            .build(),
                    )
                    .build(),
            )
            .entity(
                EntityBuilder::new("customers")
                    .table_name("customers")
                    .primary_key(["id"])
                    .dimension(
                        DimensionBuilder::new("id")
                            .data_type(DataType::Integer)
                            .expr("id")
                            .build(),
                    )
                    .build(),
            )
            .build()
    }

    #[test]
    fn exports_a_complete_layer() {
        let success = export(&sales_metadata()).unwrap();
        assert_eq!(
            success.counts,
            ExportCounts {
                dataset_count: 2,
                metric_count: 2,
                relationship_count: 1,
                ..Default::default()
            }
        );
        assert!(success.diagnostics.is_empty(), "unexpected: {:?}", success.diagnostics);
        insta::assert_snapshot!("sales_layer_yaml", success.yaml);
    }

    #[test]
    fn export_round_trips_through_import() {
        let success = export(&sales_metadata()).unwrap();
        let options = ImportOptions {
            database: None,
            platform: "test".into(),
            existing_files: Vec::new(),
        };
        let imported = import(success.yaml.as_bytes(), &options)
            .unwrap_or_else(|failure| panic!("round-trip import failed: {}", failure.failure_reason));

        assert_eq!(imported.counts.entity_count, success.counts.dataset_count);
        assert_eq!(imported.counts.measure_count, success.counts.metric_count);
        assert_eq!(imported.counts.relation_count, success.counts.relationship_count);

        let orders = imported
            .files
            .iter()
            .find(|f| f.relative_path == "orders.smdl")
            .expect("orders file");
        // Hidden flag, labels, and the aggregate shape survive the trip.
        assert!(orders.content.contains("hidden = true"));
        assert!(orders.content.contains("label = \"Orders\""));
        assert!(orders.content.contains("aggregation_type = \"sum\""));
        assert!(orders.content.contains("aggregation_type = \"count_distinct\""));
    }

    #[test]
    fn non_plain_measures_are_excluded_and_counted() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(
                        MeasureBuilder::new("plain")
                            .aggregation_type(AggregationType::Sum)
                            .expr("a")
                            .build(),
                    )
                    .measure(MeasureBuilder::new("derived").derived().expr("plain / 2").build())
                    .measure(
                        MeasureBuilder::new("filtered")
                            .aggregation_type(AggregationType::Sum)
                            .expr("a")
                            .filter("a > 1")
                            .build(),
                    )
                    .measure(
                        MeasureBuilder::new("med")
                            .aggregation_type(AggregationType::Median)
                            .expr("a")
                            .build(),
                    )
                    .measure(
                        MeasureBuilder::new("custom")
                            .aggregation_type(AggregationType::Custom)
                            .expr("f(a)")
                            .build(),
                    )
                    .build(),
            )
            .build();
        let success = export(&metadata).unwrap();
        // derived now expands; only the custom aggregation has no Ossie form
        assert_eq!(success.counts.metric_count, 4);
        assert_eq!(success.counts.excluded_metric_count, 1);
        let excluded: Vec<_> = success
            .diagnostics
            .iter()
            .filter(|d| d.code == codes::MEASURE_NOT_EXPORTABLE)
            .collect();
        assert_eq!(excluded.len(), 1);
        assert_eq!(excluded[0].item.as_deref(), Some("custom"));
        assert!(success.yaml.contains("SUM(orders.a) / 2"), "{}", success.yaml);
    }

    #[test]
    fn one_to_many_is_inverted_with_recorded_join_type() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("customers")
                    .table_name("customers")
                    .relationship(
                        RelationshipBuilder::new("orders")
                            .join_type(JoinType::OneToMany)
                            .expr("customers.id = orders.customer_id")
                            .from_entity("customers")
                            .to_entity("orders")
                            .build(),
                    )
                    .build(),
            )
            .entity(EntityBuilder::new("orders").table_name("orders").build())
            .build();
        let success = export(&metadata).unwrap();
        assert!(success.yaml.contains("from: orders"));
        assert!(success.yaml.contains("to: customers"));
        assert!(success.yaml.contains("one_to_many"));
        assert_eq!(success.counts.relationship_count, 1);
    }

    #[test]
    fn unrepresentable_relationships_are_excluded() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("a")
                    .table_name("a")
                    .relationship(
                        RelationshipBuilder::new("range_join")
                            .join_type(JoinType::ManyToOne)
                            .expr("a.ts >= b.start_ts AND a.ts < b.end_ts")
                            .from_entity("a")
                            .to_entity("b")
                            .build(),
                    )
                    .build(),
            )
            .entity(EntityBuilder::new("b").table_name("b").build())
            .build();
        let success = export(&metadata).unwrap();
        assert_eq!(success.counts.relationship_count, 0);
        assert_eq!(success.counts.excluded_relationship_count, 1);
    }

    #[test]
    fn a_quoted_join_column_keeps_its_quoting_in_the_hidden_field() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .relationship(
                        RelationshipBuilder::new("customer")
                            .join_type(JoinType::ManyToOne)
                            .expr(r#"orders."CustomerId" = customers."Id""#)
                            .from_entity("orders")
                            .to_entity("customers")
                            .build(),
                    )
                    .build(),
            )
            .entity(
                EntityBuilder::new("customers")
                    .table_name("customers")
                    .dimension(DimensionBuilder::new("customer_key").expr(r#""Id""#).build())
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        let doc: serde_json::Value = serde_yaml_bw::from_str(&success.yaml).unwrap();
        assert_eq!(
            doc["relationships"][0]["from_columns"],
            serde_json::json!(["CustomerId"])
        );
        // the dimension reading the quoted column is reused, not duplicated
        assert_eq!(
            doc["relationships"][0]["to_columns"],
            serde_json::json!(["customer_key"])
        );
        assert_eq!(doc["datasets"][0]["fields"][1]["name"], "CustomerId");
        assert_eq!(
            doc["datasets"][0]["fields"][1]["expression"]["nonportable_dialects"][0]["expression"],
            r#""CustomerId""#
        );
        assert_eq!(doc["datasets"][1]["fields"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn the_stashed_join_predicate_names_fields_so_it_restores() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .dimension(DimensionBuilder::new("customer").expr("customer_id").build())
                    .relationship(
                        RelationshipBuilder::new("active_customer")
                            .join_type(JoinType::ManyToOne)
                            .expr("orders.customer_id = customers.id AND customers.closed_at IS NULL")
                            .from_entity("orders")
                            .to_entity("customers")
                            .build(),
                    )
                    .build(),
            )
            .entity(
                EntityBuilder::new("customers")
                    .table_name("customers")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        // the join column is the dimension that reads it, the residual one a hidden field
        assert_eq!(
            relationship_payload(&success.yaml)["join_expr"],
            "orders.customer = customers.id AND customers.closed_at IS NULL"
        );
        let block = reimport_file(&success.yaml, "orders.smdl");
        assert!(
            block.contains(r#"expr = "orders.customer = customers.id AND customers.closed_at IS NULL""#),
            "{block}"
        );
    }

    #[test]
    fn an_excluded_measure_leaves_no_hidden_field() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .measure(sum_of("total", "amount"))
                    .measure(
                        MeasureBuilder::new("weird")
                            .aggregation_type(AggregationType::Custom)
                            .expr("f(amount)")
                            .build(),
                    )
                    .measure(derived("ratio", "total / weird"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert!(
            success
                .diagnostics
                .iter()
                .any(|d| d.code == codes::MEASURE_NOT_EXPORTABLE && d.item.as_deref() == Some("ratio")),
            "{:?}",
            success.diagnostics
        );
        assert!(
            !success.diagnostics.iter().any(|d| d.code == codes::HIDDEN_FIELD_ADDED),
            "{:?}",
            success.diagnostics
        );
        let doc: serde_json::Value = serde_yaml_bw::from_str(&success.yaml).unwrap();
        assert_eq!(doc["datasets"][0]["fields"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn filtered_relationship_exports_its_equality_core_with_join_expr() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("detail")
                    .table_name("detail")
                    .dimension(DimensionBuilder::new("product_key").expr("product_key").build())
                    .dimension(DimensionBuilder::new("quantity").expr("quantity").build())
                    .relationship(
                        RelationshipBuilder::new("product")
                            .join_type(JoinType::ManyToOne)
                            .expr("detail.product_key = product.product_key AND detail.quantity > 2")
                            .from_entity("detail")
                            .to_entity("product")
                            .build(),
                    )
                    .build(),
            )
            .entity(
                EntityBuilder::new("product")
                    .table_name("product")
                    .dimension(DimensionBuilder::new("product_key").expr("product_key").build())
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(success.counts.relationship_count, 1);
        assert_eq!(success.counts.excluded_relationship_count, 0);
        // the column arrays carry the equality core, the extension the full predicate
        assert!(success.yaml.contains("- product_key"));
        assert_eq!(
            relationship_payload(&success.yaml)["join_expr"],
            "detail.product_key = product.product_key AND detail.quantity > 2"
        );
        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::RELATIONSHIP_APPROXIMATED && d.item.as_deref() == Some("product")));

        // round trip: import restores the full predicate from join_expr
        let imported = crate::metadata::ossie::import::import(
            success.yaml.as_bytes(),
            &crate::metadata::ossie::import::ImportOptions {
                database: None,
                platform: "postgres".to_string(),
                existing_files: Vec::new(),
            },
        )
        .unwrap();
        let file = imported
            .files
            .iter()
            .find(|f| f.relative_path == "detail.smdl")
            .unwrap();
        assert!(file
            .content
            .contains(r#"expr = "detail.product_key = product.product_key AND detail.quantity > 2""#));
    }

    #[test]
    fn equality_to_a_third_entity_is_residual_not_core() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("a")
                    .table_name("a")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .relationship(
                        RelationshipBuilder::new("to_b")
                            .join_type(JoinType::ManyToOne)
                            .expr("a.id = b.id AND a.id = c.id")
                            .from_entity("a")
                            .to_entity("b")
                            .build(),
                    )
                    .build(),
            )
            .entity(
                EntityBuilder::new("b")
                    .table_name("b")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(success.counts.relationship_count, 1);
        assert_eq!(
            relationship_payload(&success.yaml)["join_expr"],
            "a.id = b.id AND a.id = c.id"
        );
        assert!(success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::RELATIONSHIP_APPROXIMATED));
    }

    fn sum_of(name: &str, column: &str) -> Measure {
        MeasureBuilder::new(name)
            .aggregation_type(AggregationType::Sum)
            .expr(column)
            .build()
    }

    fn count_of(name: &str, column: &str) -> Measure {
        MeasureBuilder::new(name)
            .aggregation_type(AggregationType::Count)
            .expr(column)
            .build()
    }

    fn derived(name: &str, formula: &str) -> Measure {
        MeasureBuilder::new(name).derived().expr(formula).build()
    }

    /// For tests that call the expression builders instead of `export`.
    fn splicer(entity: &Entity) -> Splicer<'static> {
        Splicer::new(&[entity], &GenericDialect {})
    }

    /// The SQL of a metric, model-scoped or on any dataset.
    fn metric_sql(yaml: &str, metric: &str) -> String {
        let doc: serde_yaml_bw::Value = serde_yaml_bw::from_str(yaml).unwrap();
        let datasets = doc["datasets"].as_sequence().unwrap();
        let found = doc["metrics"]
            .as_sequence()
            .into_iter()
            .chain(datasets.iter().filter_map(|d| d["metrics"].as_sequence()))
            .flatten()
            .find(|m| m["name"].as_str() == Some(metric))
            .unwrap_or_else(|| panic!("metric '{metric}' not exported:\n{yaml}"));
        found["expression"]["nonportable_dialects"][0]["expression"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// The content of one generated file after re-importing `yaml`.
    fn reimport_file(yaml: &str, file: &str) -> String {
        let imported = import(
            yaml.as_bytes(),
            &ImportOptions {
                database: None,
                platform: "postgres".to_string(),
                existing_files: Vec::new(),
            },
        )
        .unwrap_or_else(|failure| panic!("re-import failed: {} {:?}", failure.failure_reason, failure.diagnostics));
        imported
            .files
            .into_iter()
            .find(|f| f.relative_path == file)
            .unwrap_or_else(|| panic!("no {file} after re-import"))
            .content
    }

    fn reimport(yaml: &str) -> String {
        let imported = import(
            yaml.as_bytes(),
            &ImportOptions {
                database: None,
                platform: "postgres".to_string(),
                existing_files: Vec::new(),
            },
        )
        .unwrap_or_else(|failure| panic!("re-import failed: {}", failure.failure_reason));
        imported
            .files
            .iter()
            .map(|f| f.content.clone())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The layer `yaml` re-imports as.
    fn reimported_metadata(yaml: &str) -> Metadata {
        let imported = import(
            yaml.as_bytes(),
            &ImportOptions {
                database: None,
                platform: "postgres".to_string(),
                existing_files: Vec::new(),
            },
        )
        .unwrap_or_else(|failure| panic!("re-import failed: {}", failure.failure_reason));
        let files: Vec<(String, String)> = imported
            .files
            .into_iter()
            .map(|f| (f.relative_path, f.content))
            .collect();
        crate::metadata::provider::MetadataProvider::layer_files_metadata(&files, "postgres").unwrap()
    }

    /// The text of one `measure "<name>" { ... }` block in generated smdl.
    fn measure_block(content: &str, name: &str) -> String {
        let header = format!("measure \"{name}\" {{");
        let start = content
            .find(&header)
            .unwrap_or_else(|| panic!("no measure '{name}' in:\n{content}"));
        let end = content[start..].find("\n  }").unwrap() + start;
        content[start..end].to_string()
    }

    #[test]
    fn derived_measure_exports_as_its_expansion_and_round_trips() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(sum_of("revenue", "amount"))
                    .measure(count_of("order_count", "id"))
                    .measure(derived("aov", "revenue / NULLIF(order_count, 0)"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(success.counts.metric_count, 3);
        assert_eq!(success.counts.excluded_metric_count, 0);
        // an aggregate call is atomic: no parentheses around a plain leaf
        assert_eq!(
            metric_sql(&success.yaml, "aov"),
            "SUM(orders.amount) / NULLIF(COUNT(orders.id), 0)"
        );
        assert!(!success
            .diagnostics
            .iter()
            .any(|d| d.code == codes::MEASURE_APPROXIMATED));
        let doc: serde_yaml_bw::Value = serde_yaml_bw::from_str(&success.yaml).unwrap();
        // the plain leaves are dataset-scoped; the derived measure is the one model-scoped metric
        let payload = &doc["metrics"][0]["nonportable_extensions"][0]["data"];
        assert_eq!(payload["derived_expr"], "revenue / NULLIF(order_count, 0)");
        assert_eq!(payload["entity"], "orders");

        // re-import restores the derived shape, not the expansion
        let block = measure_block(&reimport(&success.yaml), "aov");
        assert!(block.contains("expr = \"revenue / NULLIF(order_count, 0)\""), "{block}");
        assert!(!block.contains("aggregation_type"), "{block}");
    }

    #[test]
    fn nested_derived_measure_expands_through_its_chain() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(sum_of("revenue", "amount"))
                    .measure(sum_of("cost", "cost_amount"))
                    .measure(derived("profit", "revenue - cost"))
                    .measure(derived("margin", "profit / NULLIF(revenue, 0)"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        // a derived leaf is a formula: parenthesised so precedence survives
        assert_eq!(
            metric_sql(&success.yaml, "margin"),
            "(SUM(orders.amount) - SUM(orders.cost_amount)) / NULLIF(SUM(orders.amount), 0)"
        );
        assert_eq!(success.counts.excluded_metric_count, 0);
    }

    #[test]
    fn derived_measure_over_another_entity_is_approximated_with_a_warning() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(sum_of("revenue", "amount"))
                    .measure(derived("revenue_per_customer", "revenue / customers.customer_count"))
                    .build(),
            )
            .entity(
                EntityBuilder::new("customers")
                    .table_name("customers")
                    .measure(count_of("customer_count", "id"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(
            metric_sql(&success.yaml, "revenue_per_customer"),
            "SUM(orders.amount) / COUNT(customers.id)"
        );
        let approximated: Vec<_> = success
            .diagnostics
            .iter()
            .filter(|d| d.code == codes::MEASURE_APPROXIMATED)
            .collect();
        assert_eq!(approximated.len(), 1);
        assert_eq!(approximated[0].item.as_deref(), Some("revenue_per_customer"));
        assert_eq!(success.counts.excluded_metric_count, 0);

        // the formula comes back as written, cross-entity reference included
        let block = measure_block(&reimport(&success.yaml), "revenue_per_customer");
        assert!(
            block.contains("expr = \"revenue / customers.customer_count\""),
            "{block}"
        );
    }

    #[test]
    fn derived_measure_names_a_referenced_dimension_and_a_physical_column_as_fields() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .dimension(DimensionBuilder::new("price").expr("unit_price").build())
                    .measure(sum_of("qty", "quantity"))
                    .measure(derived("scaled", "qty * price + tax"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(
            metric_sql(&success.yaml, "scaled"),
            "SUM(orders.quantity) * orders.price + orders.tax"
        );
    }

    #[test]
    fn plain_measure_filter_naming_a_dimension_names_its_field() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .dimension(
                        DimensionBuilder::new("is_active")
                            .expr("status = 'active' AND deleted_at IS NULL")
                            .build(),
                    )
                    .measure(
                        MeasureBuilder::new("active_revenue")
                            .aggregation_type(AggregationType::Sum)
                            .expr("amount")
                            .filter("is_active")
                            .build(),
                    )
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert!(success.diagnostics.is_empty(), "unexpected: {:?}", success.diagnostics);
        assert_eq!(
            metric_sql(&success.yaml, "active_revenue"),
            "SUM(CASE WHEN is_active THEN source.amount END)"
        );

        let imported = crate::metadata::ossie::import::import(
            success.yaml.as_bytes(),
            &ImportOptions {
                database: None,
                platform: "postgres".to_string(),
                existing_files: Vec::new(),
            },
        )
        .unwrap();
        assert!(imported.files[0].content.contains("filter = \"is_active\""));
    }

    #[test]
    fn plain_measure_names_dimensions_as_fields_and_columns_as_source_columns() {
        let entity = EntityBuilder::new("orders")
            .table_name("orders")
            .dimension(DimensionBuilder::new("net").expr("amount - discount").build())
            .dimension(DimensionBuilder::new("status_label").expr("status").build())
            .dimension(
                DimensionBuilder::new("is_open")
                    .expr("status = 'active' OR status = 'pending'")
                    .build(),
            )
            .build();
        // (expr, filter, dataset scope, model scope)
        let cases = [
            ("net", None, "SUM(net)", "SUM(orders.net)"),
            (
                "amount",
                Some("status_label = 'completed'"),
                "SUM(CASE WHEN status_label = 'completed' THEN source.amount END)",
                "SUM(CASE WHEN orders.status_label = 'completed' THEN orders.amount END)",
            ),
            // a field is atomic: no parentheses needed around it
            (
                "net",
                Some("NOT is_open AND region = 'EU'"),
                "SUM(CASE WHEN NOT is_open AND source.region = 'EU' THEN net END)",
                "SUM(CASE WHEN NOT orders.is_open AND orders.region = 'EU' THEN orders.net END)",
            ),
        ];
        for (expr, filter, dataset_sql, model_sql) in cases {
            let mut builder = MeasureBuilder::new("m")
                .aggregation_type(AggregationType::Sum)
                .expr(expr);
            if let Some(filter) = filter {
                builder = builder.filter(filter);
            }
            let measure = builder.build();
            let exportable = [&entity];
            let mut declared = DeclaredColumns::new(&exportable);

            let in_dataset = metric_expression(&entity, &measure, &splicer(&entity), &mut Scope::Dataset).unwrap();
            let in_model = metric_expression(
                &entity,
                &measure,
                &splicer(&entity),
                &mut Scope::Model(&mut declared, &exportable),
            )
            .unwrap();

            assert_eq!(
                in_dataset.as_deref(),
                Some(dataset_sql),
                "expr: {expr}, filter: {filter:?}"
            );
            assert_eq!(in_model.as_deref(), Some(model_sql), "expr: {expr}, filter: {filter:?}");
        }
    }

    #[test]
    fn the_placeholder_stem_steps_around_a_dimension_that_looks_like_one() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .dimension(DimensionBuilder::new("__smdl_ref_0__").expr("amount * 2").build())
                    .measure(sum_of("qty", "quantity"))
                    .measure(derived("total", "qty * __smdl_ref_0__"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(
            metric_sql(&success.yaml, "total"),
            "SUM(orders.quantity) * orders.__smdl_ref_0__"
        );
    }

    #[test]
    fn a_self_qualified_reference_resolves_logically() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders_fact")
                    .dimension(DimensionBuilder::new("net").expr("amount - discount").build())
                    .measure(sum_of("revenue", "amount"))
                    .measure(
                        MeasureBuilder::new("cnt")
                            .aggregation_type(AggregationType::Count)
                            .expr("1")
                            .build(),
                    )
                    .measure(derived("aov", "orders.revenue / orders.cnt"))
                    .measure(derived("scaled", "orders_fact.revenue * 2"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert!(
            success.diagnostics.iter().all(|d| d.code == codes::HIDDEN_FIELD_ADDED),
            "unexpected: {:?}",
            success.diagnostics
        );
        assert_eq!(metric_sql(&success.yaml, "aov"), "SUM(orders.amount) / COUNT(1)");
        assert_eq!(metric_sql(&success.yaml, "scaled"), "SUM(orders.amount) * 2");
    }

    #[test]
    fn a_self_qualified_reference_in_a_plain_measure_names_the_field() {
        let entity = EntityBuilder::new("orders")
            .table_name("orders_fact")
            .dimension(DimensionBuilder::new("net").expr("amount - discount").build())
            .build();
        let cases = [
            ("orders.net", "SUM(net)"),
            ("orders_fact.net", "SUM(net)"),
            ("orders.amount", "SUM(source.amount)"),
        ];
        for (expr, expected) in cases {
            let measure = MeasureBuilder::new("m")
                .aggregation_type(AggregationType::Sum)
                .expr(expr)
                .build();
            let result = metric_expression(&entity, &measure, &splicer(&entity), &mut Scope::Dataset).unwrap();
            assert_eq!(result.as_deref(), Some(expected), "expr: {expr}");
        }
    }

    #[test]
    fn a_plain_measure_over_another_entity_is_model_scoped() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(sum_of("m", "customers.credit"))
                    .build(),
            )
            .entity(
                EntityBuilder::new("customers")
                    .table_name("customers")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        let doc: serde_json::Value = serde_yaml_bw::from_str(&success.yaml).unwrap();
        assert_eq!(doc["metrics"][0]["name"], "m");
        assert_eq!(metric_sql(&success.yaml, "m"), "SUM(customers.credit)");
        assert_eq!(doc["datasets"][1]["fields"][1]["name"], "credit");
    }

    #[test]
    fn measure_named_like_a_dimension_resolves_its_own_name_physically() {
        let entity = EntityBuilder::new("orders")
            .table_name("orders")
            .dimension(DimensionBuilder::new("amount").expr("gross - discount").build())
            .build();
        let measure = MeasureBuilder::new("amount")
            .aggregation_type(AggregationType::Sum)
            .expr("amount")
            .build();
        let exportable = [&entity];
        let mut declared = DeclaredColumns::new(&exportable);

        let in_dataset = metric_expression(&entity, &measure, &splicer(&entity), &mut Scope::Dataset).unwrap();
        let in_model = metric_expression(
            &entity,
            &measure,
            &splicer(&entity),
            &mut Scope::Model(&mut declared, &exportable),
        )
        .unwrap();

        assert_eq!(in_dataset.as_deref(), Some("SUM(source.amount)"));
        // the field `amount` means something else: the column gets its own
        assert_eq!(in_model.as_deref(), Some("SUM(orders.amount_column)"));
        assert_eq!(
            declared.added("orders"),
            [("amount".to_string(), "amount_column".to_string())]
        );
    }

    #[test]
    fn a_field_naming_another_field_is_written_over_source_columns() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders_fact")
                    .dimension(DimensionBuilder::new("net").expr("amount - discount").build())
                    .dimension(DimensionBuilder::new("net_with_tax").expr("net * 1.2").build())
                    .dimension(DimensionBuilder::new("status").expr("status").build())
                    .dimension(
                        DimensionBuilder::new("is_big")
                            .expr("orders.net_with_tax > 100 AND status = 'x'")
                            .build(),
                    )
                    .dimension(DimensionBuilder::new("quoted").expr("\"OrderId\" + net").build())
                    .dimension(DimensionBuilder::new("unparsed").expr("amount +").build())
                    .dimension(DimensionBuilder::new("qualified").expr("orders.amount").build())
                    .dimension(DimensionBuilder::new("a").expr("b + 1").build())
                    .dimension(DimensionBuilder::new("b").expr("a + 1").build())
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        let doc: OssieDocument = serde_yaml_bw::from_str(&success.yaml).unwrap();
        let expressions: HashMap<&str, &str> = doc.model.datasets[0]
            .fields
            .iter()
            .map(|f| {
                (
                    f.name.as_str(),
                    f.expression.nonportable_dialects[0].expression.as_str(),
                )
            })
            .collect();
        assert_eq!(expressions["net"], "amount - discount");
        assert_eq!(expressions["net_with_tax"], "(amount - discount) * 1.2");
        // `status` is its own column; the self-qualified reference loses its qualifier
        assert_eq!(
            expressions["is_big"],
            "((amount - discount) * 1.2) > 100 AND status = 'x'"
        );
        // a column keeps its quoting
        assert_eq!(expressions["quoted"], "\"OrderId\" + (amount - discount)");
        // a self-qualified column alone loses its qualifier too
        assert_eq!(expressions["qualified"], "amount");
        // syntax the parser lacks is written as authored, without a warning
        assert_eq!(expressions["unparsed"], "amount +");
        // a cycle has no source form
        assert_eq!(expressions["a"], "b + 1");
        let circular: Vec<_> = success
            .diagnostics
            .iter()
            .filter(|d| d.code == codes::FIELD_APPROXIMATED)
            .filter_map(|d| d.item.as_deref())
            .collect();
        assert_eq!(circular, ["a", "b"]);
        // the authored expression rides along wherever it was rewritten
        let stashed: HashMap<&str, &str> = doc.model.datasets[0]
            .fields
            .iter()
            .filter_map(|f| {
                let data = &f.nonportable_extensions.first()?.data;
                Some((f.name.as_str(), data.get("field_expr")?.as_str()?))
            })
            .collect();
        assert_eq!(
            stashed,
            HashMap::from([
                ("net_with_tax", "net * 1.2"),
                ("is_big", "orders.net_with_tax > 100 AND status = 'x'"),
                ("quoted", "\"OrderId\" + net"),
                ("qualified", "orders.amount"),
            ])
        );
        let block = reimport_file(&success.yaml, "orders.smdl");
        assert!(block.contains("expr = \"net * 1.2\""), "{block}");
    }

    #[test]
    fn a_column_is_named_through_the_dimension_that_reads_it() {
        let orders = EntityBuilder::new("orders")
            .table_name("orders")
            .dimension(DimensionBuilder::new("status_label").expr("status").build())
            .dimension(
                DimensionBuilder::new("amount_column")
                    .expr("amount")
                    .hidden(true)
                    .build(),
            )
            .dimension(DimensionBuilder::new("amount_copy").expr("amount").build())
            .build();
        let exportable = [&orders];
        let mut declared = DeclaredColumns::new(&exportable);

        assert_eq!(declared.field_for(&orders, &qualifier("status")), "status_label");
        // a hidden dimension before any other, so a re-imported one is reused
        assert_eq!(declared.field_for(&orders, &qualifier("amount")), "amount_column");
        assert!(declared.added("orders").is_empty());
    }

    #[test]
    fn hidden_fields_are_stable_over_export_import_export() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .primary_key(["order_id"])
                    .dimension(DimensionBuilder::new("id").expr("order_id").build())
                    .measure(sum_of("amount", "amount"))
                    .build(),
            )
            .entity(
                EntityBuilder::new("customers")
                    .table_name("customers")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .measure(sum_of("order_amount", "orders.amount"))
                    .build(),
            )
            .build();
        let fields = |yaml: &str| -> Vec<Vec<String>> {
            let doc: OssieDocument = serde_yaml_bw::from_str(yaml).unwrap();
            doc.model
                .datasets
                .iter()
                .map(|d| d.fields.iter().map(|f| f.name.clone()).collect())
                .collect()
        };

        let first = export(&metadata).unwrap();
        let second = export(&reimported_metadata(&first.yaml)).unwrap();

        assert_eq!(fields(&first.yaml)[0], ["id", "amount_column"]);
        assert_eq!(fields(&second.yaml), fields(&first.yaml));
    }

    #[test]
    fn a_hidden_field_does_not_take_the_name_of_a_measure() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .dimension(DimensionBuilder::new("customer_id").expr("customer_id").build())
                    .measure(sum_of("discount", "discount * customers.rate"))
                    .relationship(
                        RelationshipBuilder::new("customer")
                            .join_type(JoinType::ManyToOne)
                            .expr("orders.customer_id = customers.id")
                            .from_entity("orders")
                            .to_entity("customers")
                            .build(),
                    )
                    .build(),
            )
            .entity(
                EntityBuilder::new("customers")
                    .table_name("customers")
                    .primary_key(["id"])
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .dimension(DimensionBuilder::new("rate").expr("rate").build())
                    .build(),
            )
            .build();

        let first = export(&metadata).unwrap();
        let reimported = reimported_metadata(&first.yaml);

        let doc: serde_json::Value = serde_yaml_bw::from_str(&first.yaml).unwrap();
        assert_eq!(doc["datasets"][0]["fields"][2]["name"], "discount_column");
        let orders = reimported.entities.iter().find(|e| e.name == "orders").unwrap();
        assert!(
            orders.measures.iter().any(|m| m.name == "discount"),
            "{:?}",
            orders.measures
        );
        assert!(orders
            .dimensions
            .iter()
            .any(|d| d.name == "discount_column" && d.hidden));
    }

    #[test]
    fn a_metric_column_keeps_its_quoting() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(sum_of("total", "\"OrderTotal\""))
                    .measure(sum_of("credit", "customers.\"CreditLimit\""))
                    .build(),
            )
            .entity(
                EntityBuilder::new("customers")
                    .table_name("customers")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(metric_sql(&success.yaml, "total"), "SUM(source.\"OrderTotal\")");
        assert_eq!(metric_sql(&success.yaml, "credit"), "SUM(customers.CreditLimit)");
        let doc: OssieDocument = serde_yaml_bw::from_str(&success.yaml).unwrap();
        let hidden = &doc.model.datasets[1].fields[1];
        assert_eq!(hidden.name, "CreditLimit");
        assert_eq!(hidden.expression.nonportable_dialects[0].expression, "\"CreditLimit\"");
    }

    #[test]
    fn plain_measure_over_circular_dimensions_names_the_field() {
        // a dimension is no longer expanded, so its cycle stays in the field
        // expressions, where the layer itself has it
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .dimension(DimensionBuilder::new("a").expr("b + 1").build())
                    .dimension(DimensionBuilder::new("b").expr("a + 1").build())
                    .measure(sum_of("total", "a"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(success.counts.excluded_metric_count, 0);
        assert_eq!(metric_sql(&success.yaml, "total"), "SUM(a)");
    }

    #[test]
    fn derived_measure_names_a_chained_dimension_as_its_field() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .dimension(DimensionBuilder::new("net").expr("amount - discount").build())
                    .dimension(DimensionBuilder::new("net_with_tax").expr("net * 1.2").build())
                    .measure(sum_of("qty", "quantity"))
                    .measure(derived("scaled", "qty * net_with_tax"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(
            metric_sql(&success.yaml, "scaled"),
            "SUM(orders.quantity) * orders.net_with_tax"
        );
    }

    #[test]
    fn explicit_aggregate_measure_exports_qualified_and_round_trips() {
        // the spec's explicit form: no aggregation_type, the aggregate written in expr
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("sales")
                    .table_name("sales")
                    .measure(derived("revenue", "SUM(unit_quantity * unit_price_amount)"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(
            metric_sql(&success.yaml, "revenue"),
            "SUM(sales.unit_quantity * sales.unit_price_amount)"
        );
        let block = measure_block(&reimport(&success.yaml), "revenue");
        assert!(
            block.contains("expr = \"SUM(unit_quantity * unit_price_amount)\""),
            "{block}"
        );
        assert!(!block.contains("aggregation_type"), "{block}");
    }

    #[test]
    fn measure_name_inside_its_own_formula_is_the_physical_column() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(derived("revenue", "SUM(revenue) * 2"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        // the hidden field over `revenue` must not take the measure's name
        assert_eq!(metric_sql(&success.yaml, "revenue"), "SUM(orders.revenue_column) * 2");
    }

    #[test]
    fn derived_measure_referencing_an_excluded_entity_is_excluded() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(sum_of("revenue", "amount"))
                    .measure(derived("per_customer", "revenue / customers.customer_count"))
                    .build(),
            )
            // no source: the entity is excluded, and with it every leaf it owns
            .entity(
                EntityBuilder::new("customers")
                    .measure(count_of("customer_count", "id"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        let reason = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::MEASURE_NOT_EXPORTABLE && d.item.as_deref() == Some("per_customer"))
            .map(|d| d.message.clone())
            .expect("per_customer excluded");
        assert!(reason.contains("entity 'customers' is not exported"), "{reason}");
    }

    #[test]
    fn circular_derived_measures_are_excluded_with_the_chain() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(derived("a", "b * 2"))
                    .measure(derived("b", "a * 2"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(success.counts.metric_count, 0);
        assert_eq!(success.counts.excluded_metric_count, 2);
        let reason = &success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::MEASURE_NOT_EXPORTABLE && d.item.as_deref() == Some("a"))
            .unwrap()
            .message;
        assert!(
            reason.contains("circular (orders.a -> orders.b -> orders.a)"),
            "{reason}"
        );
    }

    #[test]
    fn derived_measure_over_a_custom_leaf_is_excluded() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(
                        MeasureBuilder::new("weird")
                            .aggregation_type(AggregationType::Custom)
                            .expr("f(a)")
                            .build(),
                    )
                    .measure(derived("doubled", "weird * 2"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(success.counts.excluded_metric_count, 2);
        let reason = &success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::MEASURE_NOT_EXPORTABLE && d.item.as_deref() == Some("doubled"))
            .unwrap()
            .message;
        assert!(
            reason.contains("references measure 'orders.weird', which uses a custom aggregation"),
            "{reason}"
        );
    }

    fn approximated_items(success: &ExportSuccess) -> Vec<String> {
        success
            .diagnostics
            .iter()
            .filter(|d| d.code == codes::MEASURE_APPROXIMATED)
            .filter_map(|d| d.item.clone())
            .collect()
    }

    fn exclusion_message(success: &ExportSuccess, item: &str) -> String {
        success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::MEASURE_NOT_EXPORTABLE && d.item.as_deref() == Some(item))
            .map(|d| d.message.clone())
            .unwrap_or_else(|| panic!("'{item}' was not excluded:\n{:#?}", success.diagnostics))
    }

    #[test]
    fn three_level_derived_chain_parenthesises_each_hop_and_round_trips() {
        // declared root-first: lookup is by name, not by position
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(derived("margin_bps", "margin * 10000"))
                    .measure(derived("margin", "profit / NULLIF(revenue, 0)"))
                    .measure(derived("profit", "revenue - cost"))
                    .measure(sum_of("revenue", "amount"))
                    .measure(sum_of("cost", "cost_amount"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(success.counts.metric_count, 5);
        assert_eq!(success.counts.excluded_metric_count, 0);
        assert_eq!(
            metric_sql(&success.yaml, "margin_bps"),
            "((SUM(orders.amount) - SUM(orders.cost_amount)) / NULLIF(SUM(orders.amount), 0)) * 10000"
        );
        assert!(approximated_items(&success).is_empty());

        // every level comes back as its own formula, not as the expansion
        let content = reimport(&success.yaml);
        for (name, formula) in [
            ("margin_bps", "margin * 10000"),
            ("margin", "profit / NULLIF(revenue, 0)"),
            ("profit", "revenue - cost"),
        ] {
            let block = measure_block(&content, name);
            assert!(block.contains(&format!("expr = \"{formula}\"")), "{block}");
            assert!(!block.contains("aggregation_type"), "{block}");
        }
    }

    #[test]
    fn repeated_and_diamond_references_each_get_their_own_splice() {
        // `spread` names `margin` twice; `margin` and `cost_ratio` share `revenue`
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(sum_of("revenue", "amount"))
                    .measure(sum_of("cost", "cost_amount"))
                    .measure(derived("profit", "revenue - cost"))
                    .measure(derived("margin", "profit / revenue"))
                    .measure(derived("cost_ratio", "cost / revenue"))
                    .measure(derived("spread", "(margin - cost_ratio) / margin"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        let margin = "((SUM(orders.amount) - SUM(orders.cost_amount)) / SUM(orders.amount))";
        let cost_ratio = "(SUM(orders.cost_amount) / SUM(orders.amount))";
        assert_eq!(
            metric_sql(&success.yaml, "spread"),
            format!("({margin} - {cost_ratio}) / {margin}")
        );
        assert_eq!(success.counts.excluded_metric_count, 0);
    }

    #[test]
    fn more_than_ten_references_keep_their_placeholders_apart() {
        // placeholder 1 must not be spliced into placeholder 10, 11, ...
        let terms: Vec<String> = (0..12)
            .map(|i| if i % 2 == 0 { "a" } else { "b" }.to_string())
            .collect();
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("t")
                    .table_name("t")
                    .measure(sum_of("a", "x"))
                    .measure(count_of("b", "y"))
                    .measure(derived("many", &terms.join(" + ")))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        let expected: Vec<&str> = (0..12)
            .map(|i| if i % 2 == 0 { "SUM(t.x)" } else { "COUNT(t.y)" })
            .collect();
        assert_eq!(metric_sql(&success.yaml, "many"), expected.join(" + "));
    }

    #[test]
    fn approximation_propagates_through_a_derived_hop() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(sum_of("revenue", "amount"))
                    .measure(derived("per_customer", "revenue / customers.customer_count"))
                    // reaches `customers` only through `per_customer`
                    .measure(derived("per_customer_x2", "per_customer * 2"))
                    .build(),
            )
            .entity(
                EntityBuilder::new("customers")
                    .table_name("customers")
                    .measure(count_of("customer_count", "id"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(
            metric_sql(&success.yaml, "per_customer_x2"),
            "(SUM(orders.amount) / COUNT(customers.id)) * 2"
        );
        assert_eq!(approximated_items(&success), vec!["per_customer", "per_customer_x2"]);
    }

    #[test]
    fn derived_leaf_on_another_entity_expands_in_its_owner_namespace() {
        // `weighted` lives on customers: its dimension and its bare column
        // name fields of `customers`, not of the host `orders`
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(sum_of("revenue", "amount"))
                    .measure(derived("per_weighted", "revenue / customers.weighted"))
                    .build(),
            )
            .entity(
                EntityBuilder::new("customers")
                    .table_name("customers")
                    .dimension(DimensionBuilder::new("tier_weight").expr("weight").build())
                    .measure(count_of("headcount", "id"))
                    .measure(derived("weighted", "headcount * tier_weight + bonus"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(
            metric_sql(&success.yaml, "per_weighted"),
            "SUM(orders.amount) / (COUNT(customers.id) * customers.tier_weight + customers.bonus)"
        );
        assert_eq!(
            metric_sql(&success.yaml, "weighted"),
            "COUNT(customers.id) * customers.tier_weight + customers.bonus"
        );
        // only the cross-entity measure is approximate; `weighted` is exact on its own entity
        assert_eq!(approximated_items(&success), vec!["per_weighted"]);
    }

    #[test]
    fn circular_derivations_report_the_chain_from_the_exported_measure() {
        struct Case {
            name: &'static str,
            entities: Vec<(&'static str, Vec<(&'static str, &'static str)>)>,
            item: &'static str,
            chain: &'static str,
            excluded: u32,
        }
        let cases = [
            Case {
                name: "entered from outside the cycle",
                entities: vec![("orders", vec![("d", "a + 1"), ("a", "b * 2"), ("b", "a * 2")])],
                item: "d",
                chain: "orders.d -> orders.a -> orders.b -> orders.a",
                excluded: 3,
            },
            Case {
                name: "three-node cycle",
                entities: vec![("orders", vec![("a", "b + 1"), ("b", "c + 1"), ("c", "a + 1")])],
                item: "b",
                chain: "orders.b -> orders.c -> orders.a -> orders.b",
                excluded: 3,
            },
            Case {
                name: "cycle across entities",
                entities: vec![
                    ("orders", vec![("a", "customers.b * 2")]),
                    ("customers", vec![("b", "orders.a * 2")]),
                ],
                item: "a",
                chain: "orders.a -> customers.b -> orders.a",
                excluded: 2,
            },
        ];

        for case in cases {
            let mut builder = MetadataBuilder::new().catalog("layer");
            for (entity, measures) in &case.entities {
                let mut entity_builder = EntityBuilder::new(entity).table_name(entity);
                for (name, formula) in measures {
                    entity_builder = entity_builder.measure(derived(name, formula));
                }
                builder = builder.entity(entity_builder.build());
            }
            let success = export(&builder.build()).unwrap();

            assert_eq!(success.counts.metric_count, 0, "{}", case.name);
            assert_eq!(success.counts.excluded_metric_count, case.excluded, "{}", case.name);
            let message = exclusion_message(&success, case.item);
            assert!(
                message.ends_with(&format!("its derivation is circular ({})", case.chain)),
                "{}: {message}",
                case.name
            );
        }
    }

    #[test]
    fn nested_failure_names_the_exported_measure_and_the_path() {
        let custom = |name: &str| {
            MeasureBuilder::new(name)
                .aggregation_type(AggregationType::Custom)
                .expr("f(a)")
                .build()
        };
        struct Case {
            name: &'static str,
            measures: Vec<Measure>,
            expected: &'static str,
        }
        let cases = [
            Case {
                name: "custom leaf one hop down",
                measures: vec![custom("weird"), derived("mid", "weird + 1"), derived("top", "mid * 2")],
                expected: "measure 'orders.top' was excluded: through orders.mid, \
                           it references measure 'orders.weird', which uses a custom aggregation",
            },
            Case {
                name: "custom leaf two hops down",
                measures: vec![
                    custom("weird"),
                    derived("low", "weird + 1"),
                    derived("mid", "low + 1"),
                    derived("top", "mid * 2"),
                ],
                expected: "measure 'orders.top' was excluded: through orders.mid -> orders.low, \
                           it references measure 'orders.weird', which uses a custom aggregation",
            },
            Case {
                name: "unparsable formula one hop down",
                measures: vec![derived("bad", "1 +"), derived("top", "bad * 2")],
                expected: "measure 'orders.top' was excluded: through orders.bad, expression does not parse:",
            },
            Case {
                name: "filtered derived measure one hop down",
                measures: vec![
                    sum_of("revenue", "amount"),
                    MeasureBuilder::new("mid")
                        .derived()
                        .expr("revenue * 2")
                        .filter("x = 1")
                        .build(),
                    derived("top", "mid * 2"),
                ],
                expected:
                    "measure 'orders.top' was excluded: through orders.mid, a derived measure cannot carry a filter",
            },
            Case {
                name: "missing entity one hop down",
                measures: vec![derived("mid", "nowhere.total + 1"), derived("top", "mid * 2")],
                expected: "measure 'orders.top' was excluded: through orders.mid, \
                           it references 'nowhere.total', and entity 'nowhere' is not exported",
            },
            Case {
                name: "failure in the exported measure's own formula has no path",
                measures: vec![custom("weird"), derived("top", "weird * 2")],
                expected: "measure 'orders.top' was excluded: \
                           it references measure 'orders.weird', which uses a custom aggregation",
            },
        ];

        for case in cases {
            let mut entity = EntityBuilder::new("orders").table_name("orders");
            for measure in case.measures {
                entity = entity.measure(measure);
            }
            let metadata = MetadataBuilder::new().catalog("layer").entity(entity.build()).build();
            let success = export(&metadata).unwrap();

            let message = exclusion_message(&success, "top");
            assert!(message.starts_with(case.expected), "{}:\n  {message}", case.name);
        }
    }

    #[test]
    fn filtered_measure_exports_as_case_expansion_and_round_trips() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(
                        MeasureBuilder::new("closed_total")
                            .aggregation_type(AggregationType::Sum)
                            .expr("amount")
                            .filter("status = 'closed'")
                            .build(),
                    )
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(success.counts.metric_count, 1);
        assert_eq!(success.counts.excluded_metric_count, 0);
        // the folded aggregate is exact for every consumer
        assert!(success
            .yaml
            .contains("SUM(CASE WHEN source.status = 'closed' THEN source.amount END)"));
        let doc: serde_yaml_bw::Value = serde_yaml_bw::from_str(&success.yaml).unwrap();
        let payload = &doc["datasets"][0]["metrics"][0]["nonportable_extensions"][0]["data"];
        assert_eq!(payload["filter"], "status = 'closed'");
        assert_eq!(payload["measure_expr"], "amount");

        // re-import restores the clean shape
        let imported = crate::metadata::ossie::import::import(
            success.yaml.as_bytes(),
            &crate::metadata::ossie::import::ImportOptions {
                database: None,
                platform: "postgres".to_string(),
                existing_files: Vec::new(),
            },
        )
        .unwrap();
        let content = &imported.files[0].content;
        assert!(content.contains("expr = \"amount\""));
        assert!(content.contains("filter = \"status = 'closed'\""));
        assert!(!content.contains("CASE WHEN"));
    }

    /// `orders` many-to-one `customers`, with `measure` on `orders`.
    fn orders_to_customers_with(measure: Measure) -> Metadata {
        MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .dimension(DimensionBuilder::new("customer_id").expr("customer_id").build())
                    .measure(measure)
                    .relationship(
                        RelationshipBuilder::new("customer")
                            .join_type(JoinType::ManyToOne)
                            .expr("orders.customer_id = customers.id")
                            .from_entity("orders")
                            .to_entity("customers")
                            .build(),
                    )
                    .build(),
            )
            .entity(
                EntityBuilder::new("customers")
                    .table_name("customers")
                    .primary_key(["id"])
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .dimension(DimensionBuilder::new("region").expr("region").build())
                    .build(),
            )
            .build()
    }

    /// Metric SQL cannot always name the measure's entity: a filter over a
    /// related entity spans two datasets, and `COUNT(1)` names none. The
    /// stashed `entity` carries it.
    #[test]
    fn a_measure_whose_sql_does_not_name_its_entity_round_trips() {
        let cases = [
            (
                MeasureBuilder::new("m")
                    .aggregation_type(AggregationType::Sum)
                    .expr("amount")
                    .filter("customers.region = 'EU'")
                    .build(),
                "SUM(CASE WHEN customers.region = 'EU' THEN orders.amount END)",
                vec![
                    "expr = \"amount\"",
                    "filter = \"customers.region = 'EU'\"",
                    "aggregation_type = \"sum\"",
                ],
            ),
            (
                count_of("m", "1"),
                "COUNT(1)",
                vec!["expr = \"1\"", "aggregation_type = \"count\""],
            ),
        ];
        for (measure, sql, expected) in cases {
            let success = export(&orders_to_customers_with(measure)).unwrap();
            assert_eq!(metric_sql(&success.yaml, "m"), sql);

            let imported = import(
                success.yaml.as_bytes(),
                &ImportOptions {
                    database: None,
                    platform: "postgres".to_string(),
                    existing_files: Vec::new(),
                },
            )
            .unwrap_or_else(|failure| panic!("{sql}: re-import failed: {}", failure.failure_reason));
            assert_eq!(
                imported.counts.skipped_metric_count, 0,
                "{sql}: {:?}",
                imported.diagnostics
            );
            let orders = imported
                .files
                .iter()
                .find(|f| f.relative_path == "orders.smdl")
                .expect("orders file");
            let block = measure_block(&orders.content, "m");
            for line in expected {
                assert!(block.contains(line), "{sql}: missing {line}\n{block}");
            }
        }
    }

    /// Every metric the retail layer exports comes back on re-import. The
    /// layer covers the measure shapes the engine supports, so a shape that
    /// exports but does not re-import fails here.
    /// The `tests/metadata/retail` layer.
    fn retail_metadata() -> Metadata {
        fixture_metadata("retail")
    }

    /// A `tests/metadata/<fixture>` layer.
    fn fixture_metadata(fixture: &str) -> Metadata {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/metadata")
            .join(fixture);
        let mut files: Vec<(String, String)> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "smdl"))
            .map(|path| {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                (name, std::fs::read_to_string(&path).unwrap())
            })
            .collect();
        files.sort();
        crate::metadata::provider::MetadataProvider::layer_files_metadata(&files, "postgres").unwrap()
    }

    #[test]
    fn every_name_in_the_exported_retail_document_is_a_field() {
        // 0.3.0 name resolution: keys, relationship columns and model-scoped
        // `dataset.x` name fields; a dataset-scoped metric names its own
        // fields bare and source columns as `source.x`.
        use crate::sqlparser::ast::visit_expressions;
        let success = export(&retail_metadata()).unwrap();
        let doc: OssieDocument = serde_yaml_bw::from_str(&success.yaml).unwrap();
        let fields: HashMap<&str, HashSet<&str>> = doc
            .model
            .datasets
            .iter()
            .map(|d| (d.name.as_str(), d.fields.iter().map(|f| f.name.as_str()).collect()))
            .collect();
        let mut unresolved: Vec<String> = Vec::new();
        let check = |scope: Option<&str>, metric: &Metric| {
            let mut unresolved = Vec::new();
            let sql = &metric.expression.nonportable_dialects[0].expression;
            let expr = parse_expression(sql, &GenericDialect {}).unwrap();
            let _ = visit_expressions(&expr, |node: &SqlAst::Expr| {
                let resolved = match (node, scope) {
                    (SqlAst::Expr::Identifier(name), Some(dataset)) => fields[dataset].contains(name.value.as_str()),
                    (SqlAst::Expr::CompoundIdentifier(parts), Some(_)) => parts[0].value == "source",
                    (SqlAst::Expr::CompoundIdentifier(parts), None) => fields
                        .get(parts[0].value.as_str())
                        .is_some_and(|names| names.contains(parts[1].value.as_str())),
                    _ => true,
                };
                if !resolved {
                    unresolved.push(format!("{}: {node}", metric.name));
                }
                ControlFlow::<()>::Continue(())
            });
            unresolved
        };
        for dataset in &doc.model.datasets {
            unresolved.extend(
                dataset
                    .metrics
                    .iter()
                    .flat_map(|metric| check(Some(&dataset.name), metric)),
            );
            // a field expression reads source columns, never another field
            for field in &dataset.fields {
                let sql = &field.expression.nonportable_dialects[0].expression;
                let expr = parse_expression(sql, &GenericDialect {}).unwrap();
                let _ = visit_expressions(&expr, |node: &SqlAst::Expr| {
                    if let SqlAst::Expr::Identifier(name) = node {
                        let shadowing = dataset.fields.iter().any(|other| {
                            other.name == name.value
                                && other.name != field.name
                                && other.expression.nonportable_dialects[0].expression != name.value
                        });
                        if shadowing {
                            unresolved.push(format!("{}.{}: {name}", dataset.name, field.name));
                        }
                    }
                    ControlFlow::<()>::Continue(())
                });
            }
            for column in &dataset.primary_key {
                if !fields[dataset.name.as_str()].contains(column.as_str()) {
                    unresolved.push(format!("{} primary key: {column}", dataset.name));
                }
            }
        }
        unresolved.extend(doc.model.metrics.iter().flat_map(|metric| check(None, metric)));
        for relationship in &doc.model.relationships {
            for (dataset, columns) in [
                (&relationship.from, &relationship.from_columns),
                (&relationship.to, &relationship.to_columns),
            ] {
                for column in columns {
                    if !fields[dataset.as_str()].contains(column.as_str()) {
                        unresolved.push(format!("{}: {dataset}.{column}", relationship.name));
                    }
                }
            }
        }

        assert!(unresolved.is_empty(), "{unresolved:#?}");
        assert!(!doc.model.metrics.is_empty() && doc.model.datasets.iter().any(|d| !d.metrics.is_empty()));
    }

    #[test]
    fn the_retail_export_writes_portable_sql_only_where_engines_agree() {
        let success = export(&retail_metadata()).unwrap();
        let doc: OssieDocument = serde_yaml_bw::from_str(&success.yaml).unwrap();
        let expressions: Vec<&Expression> = doc
            .model
            .datasets
            .iter()
            .flat_map(|d| {
                d.fields
                    .iter()
                    .map(|f| &f.expression)
                    .chain(d.metrics.iter().map(|m| &m.expression))
            })
            .chain(doc.model.metrics.iter().map(|m| &m.expression))
            .collect();

        let portable: Vec<&str> = expressions.iter().filter_map(|e| e.sql.as_deref()).collect();
        assert!(
            portable.len() > expressions.len() / 2,
            "{} of {}",
            portable.len(),
            expressions.len()
        );
        for sql in portable {
            assert!(
                !sql.contains('/') && !sql.contains("::") && !sql.contains('\\'),
                "{sql}"
            );
        }
        // a ratio keeps to the dialect entries
        assert!(expressions
            .iter()
            .any(|e| e.sql.is_none() && e.nonportable_dialects[0].expression.contains('/')));
    }

    #[test]
    fn every_exported_retail_metric_re_imports() {
        let success = export(&retail_metadata()).unwrap();
        let imported = import(
            success.yaml.as_bytes(),
            &ImportOptions {
                database: None,
                platform: "postgres".to_string(),
                existing_files: Vec::new(),
            },
        )
        .unwrap_or_else(|failure| panic!("re-import failed: {} {:?}", failure.failure_reason, failure.diagnostics));

        let skipped: Vec<_> = imported
            .diagnostics
            .iter()
            .filter(|d| d.code == codes::METRIC_NOT_IMPORTABLE)
            .collect();
        assert!(skipped.is_empty(), "{skipped:#?}");
        assert_eq!(imported.counts.skipped_metric_count, 0);
        assert_eq!(imported.counts.measure_count, success.counts.metric_count);
    }

    #[test]
    fn median_measure_exports_and_round_trips() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(
                        MeasureBuilder::new("median_amount")
                            .aggregation_type(AggregationType::Median)
                            .expr("amount")
                            .build(),
                    )
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(success.counts.metric_count, 1);
        assert_eq!(success.counts.excluded_metric_count, 0);
        assert!(success.yaml.contains("MEDIAN(source.amount)"));

        let imported = crate::metadata::ossie::import::import(
            success.yaml.as_bytes(),
            &crate::metadata::ossie::import::ImportOptions {
                database: None,
                platform: "postgres".to_string(),
                existing_files: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(imported.counts.measure_count, 1);
        assert!(imported.files[0].content.contains("aggregation_type = \"median\""));
    }

    #[test]
    fn snowflake_layer_labels_expressions_with_the_snowflake_dialect() {
        let mut metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .dimension(DimensionBuilder::new("amount").expr("amount").build())
                    .build(),
            )
            .build();
        metadata.platform = "snowflake".to_string();

        let success = export(&metadata).unwrap();

        // the platform slot carries the honest label; the ANSI_SQL slot
        // keeps cross-platform imports working
        assert!(success.yaml.contains("dialect: SNOWFLAKE"));
        assert!(success.yaml.contains("dialect: ANSI_SQL"));

        let imported = crate::metadata::ossie::import::import(
            success.yaml.as_bytes(),
            &crate::metadata::ossie::import::ImportOptions {
                database: None,
                platform: "postgres".to_string(),
                existing_files: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(imported.counts.dimension_count, 1);
    }

    #[test]
    fn a_table_the_dotted_string_would_rebind_is_written_structured_and_round_trips() {
        // (schema_name, table_name, identifier in the document)
        let cases: [(Option<&str>, &str, &str); 3] = [
            (Some("public"), "orders.v2", "[public, orders.v2]"),
            (None, "order lines", "[order lines]"),
            (Some("My Schema"), "orders", "[My Schema, orders]"),
        ];
        for (schema, table, identifier) in cases {
            let mut entity = EntityBuilder::new("orders").table_name(table);
            if let Some(schema) = schema {
                entity = entity.schema_name(schema);
            }
            let metadata = MetadataBuilder::new().catalog("layer").entity(entity.build()).build();

            let success = export(&metadata).unwrap();

            let document: OssieDocument = serde_yaml_bw::from_str(&success.yaml).unwrap();
            let Source::Structured(StructuredSource::Table { identifier: written }) =
                &document.model.datasets[0].source
            else {
                panic!("{table}: expected a structured source in\n{}", success.yaml);
            };
            assert_eq!(format!("[{}]", written.join(", ")), identifier);
            assert!(
                !success
                    .diagnostics
                    .iter()
                    .any(|d| d.code == codes::SOURCE_NOT_IMPORTABLE),
                "{table}: {:?}",
                success.diagnostics
            );

            let imported = crate::metadata::ossie::import::import(
                success.yaml.as_bytes(),
                &crate::metadata::ossie::import::ImportOptions {
                    database: None,
                    platform: "postgres".to_string(),
                    existing_files: Vec::new(),
                },
            )
            .unwrap();
            let content = &imported.files[0].content;
            assert!(content.contains(&format!("table_name = \"{table}\"")), "{content}");
            if let Some(schema) = schema {
                assert!(content.contains(&format!("schema_name = \"{schema}\"")), "{content}");
            }
        }
    }

    #[test]
    fn a_source_naming_a_database_warns_that_import_checks_it() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .schema_name("warehouse.public")
                    .table_name("orders")
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        let diagnostic = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::SOURCE_NOT_IMPORTABLE)
            .expect("round-trip warning");
        assert!(
            diagnostic
                .message
                .contains("names database 'warehouse'; it re-imports as table 'orders' in schema 'public' only"),
            "{}",
            diagnostic.message
        );
        assert!(
            diagnostic.message.contains("refuses the whole document"),
            "{}",
            diagnostic.message
        );
    }

    #[test]
    fn a_name_the_importer_would_refuse_is_warned_about() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("Sales 2024")
                    .table_name("sales")
                    .dimension(DimensionBuilder::new("unit price").expr("price").build())
                    .measure(sum_of("gross margin", "amount"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        let warned: Vec<&str> = success
            .diagnostics
            .iter()
            .filter(|d| d.code == codes::NAME_NOT_IMPORTABLE)
            .map(|d| d.message.as_str())
            .collect();
        assert_eq!(warned.len(), 3, "{warned:?}");
        assert!(
            warned.iter().all(|m| m.contains("import refuses the whole document")),
            "{warned:?}"
        );
        assert!(warned.iter().any(|m| m.contains("dataset 'Sales 2024'")), "{warned:?}");
        assert!(
            success
                .diagnostics
                .iter()
                .filter(|d| d.code == codes::NAME_NOT_IMPORTABLE)
                .all(|d| d.dataset.as_deref() == Some("Sales 2024")),
            "{:?}",
            success.diagnostics
        );
        assert!(warned.iter().any(|m| m.contains("field 'unit price'")), "{warned:?}");
        assert!(warned.iter().any(|m| m.contains("metric 'gross margin'")), "{warned:?}");
    }

    #[test]
    fn a_join_on_an_undeclared_column_names_a_hidden_field_and_round_trips() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .relationship(
                        RelationshipBuilder::new("customer")
                            .join_type(JoinType::ManyToOne)
                            .expr("orders.customer_id = customers.id")
                            .from_entity("orders")
                            .to_entity("customers")
                            .build(),
                    )
                    .build(),
            )
            .entity(
                EntityBuilder::new("customers")
                    .table_name("customers")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(success.counts.relationship_count, 1);
        let doc: serde_json::Value = serde_yaml_bw::from_str(&success.yaml).unwrap();
        assert_eq!(
            doc["relationships"][0]["from_columns"],
            serde_json::json!(["customer_id"])
        );
        assert_eq!(
            doc["datasets"][0]["fields"][1],
            serde_json::json!({
                "name": "customer_id",
                "expression": {
                    "sql": "customer_id",
                    "nonportable_dialects": [
                        {"dialect": "POSTGRES", "expression": "customer_id"},
                        {"dialect": "ANSI_SQL", "expression": "customer_id"}
                    ]
                },
                "nonportable_extensions": [{"vendor_name": "COGINITI", "data": {"hidden": true, "v": 1}}]
            })
        );
        let note = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::HIDDEN_FIELD_ADDED)
            .expect("hidden field note");
        assert_eq!(note.severity, Severity::Info);
        assert_eq!(note.dataset.as_deref(), Some("orders"));
        assert!(
            note.message.contains("relationship 'orders.customer' reads it"),
            "{}",
            note.message
        );

        let block = reimport_file(&success.yaml, "orders.smdl");
        assert!(block.contains("relationship \"customer\""), "{block}");
    }

    #[test]
    fn a_layer_whose_columns_are_all_fields_gets_no_hidden_field() {
        let success = export(&sales_metadata()).unwrap();

        assert!(
            !success.diagnostics.iter().any(|d| d.code == codes::HIDDEN_FIELD_ADDED),
            "unexpected: {:?}",
            success.diagnostics
        );
    }

    #[test]
    fn a_dataset_name_that_is_not_a_legal_file_name_is_warned_about() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("con")
                    .table_name("con")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        let warning = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::NAME_NOT_IMPORTABLE)
            .expect("round-trip warning");
        assert!(warning.message.contains("reserved device name"), "{}", warning.message);
    }

    #[test]
    fn dataset_names_colliding_by_case_in_one_layer_are_reported() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("Orders")
                    .table_name("orders")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .build(),
            )
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders_v2")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        let warning = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::DATASET_NAME_SHARED)
            .expect("collision warning");
        assert_eq!(warning.model, None);
        assert!(warning.message.contains("'Orders'"), "{}", warning.message);
        assert!(warning.message.contains("differ only in case"), "{}", warning.message);
    }

    #[test]
    fn a_primary_key_column_that_is_not_a_field_gets_a_hidden_field() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .primary_key(["order_id", "tenant_id"])
                    .dimension(DimensionBuilder::new("order_id").expr("order_id").build())
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        let doc: serde_json::Value = serde_yaml_bw::from_str(&success.yaml).unwrap();
        assert_eq!(
            doc["datasets"][0]["primary_key"],
            serde_json::json!(["order_id", "tenant_id"])
        );
        assert_eq!(doc["datasets"][0]["fields"][1]["name"], "tenant_id");
        let note = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::HIDDEN_FIELD_ADDED)
            .expect("hidden field note");
        assert!(note.message.contains("'orders.tenant_id'"), "{}", note.message);
        assert!(
            note.message.contains("the primary key of entity 'orders' reads it"),
            "{}",
            note.message
        );
        assert!(reimport_file(&success.yaml, "orders.smdl").contains("\"tenant_id\""));
    }

    #[test]
    fn a_hidden_field_over_a_column_that_is_no_identifier_gets_an_identifier() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .primary_key(["Order Id", "2024 total"])
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .measure(sum_of("credit", "customers.\"Credit Limit\""))
                    .build(),
            )
            .entity(
                EntityBuilder::new("customers")
                    .table_name("customers")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        let doc: OssieDocument = serde_yaml_bw::from_str(&success.yaml).unwrap();
        let hidden = |dataset: usize| -> Vec<(String, String)> {
            doc.model.datasets[dataset].fields[1..]
                .iter()
                .map(|f| (f.name.clone(), f.expression.nonportable_dialects[0].expression.clone()))
                .collect()
        };
        assert_eq!(
            hidden(0),
            [
                ("Order_Id".to_string(), "\"Order Id\"".to_string()),
                ("_2024_total".to_string(), "\"2024 total\"".to_string()),
            ]
        );
        assert_eq!(
            hidden(1),
            [("Credit_Limit".to_string(), "\"Credit Limit\"".to_string())]
        );
        assert_eq!(metric_sql(&success.yaml, "credit"), "SUM(customers.Credit_Limit)");
        assert!(reimport_file(&success.yaml, "orders.smdl").contains("\"Order_Id\""));
    }

    #[test]
    fn ordinary_names_are_not_warned_about() {
        let success = export(&sales_metadata()).unwrap();

        assert!(
            !success.diagnostics.iter().any(|d| d.code == codes::NAME_NOT_IMPORTABLE),
            "unexpected: {:?}",
            success.diagnostics
        );
    }

    #[test]
    fn a_blank_source_is_reported_as_failing_re_import() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(EntityBuilder::new("orders").table_name("   ").build())
            .build();

        let success = export(&metadata).unwrap();

        let warning = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::SOURCE_NOT_IMPORTABLE)
            .expect("round-trip warning");
        assert!(warning.message.contains("empty source"), "{}", warning.message);
        assert!(warning.message.contains("fail re-import"), "{}", warning.message);
    }

    #[test]
    fn an_empty_source_excludes_the_entity() {
        // the schema requires a non-empty `source`
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(EntityBuilder::new("orders").table_name("").build())
            .entity(EntityBuilder::new("returns").query("").build())
            .entity(EntityBuilder::new("customers").table_name("customers").build())
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(success.counts.dataset_count, 1);
        assert_eq!(success.counts.excluded_dataset_count, 2);
        let excluded: Vec<_> = success
            .diagnostics
            .iter()
            .filter(|d| d.code == codes::ENTITY_EXCLUDED)
            .map(|d| d.dataset.as_deref())
            .collect();
        assert_eq!(excluded, [Some("orders"), Some("returns")]);
    }

    #[test]
    fn a_source_that_round_trips_is_not_warned_about() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .schema_name("public")
                    .table_name("orders")
                    .build(),
            )
            .entity(EntityBuilder::new("returns").table_name("returns").build())
            .build();

        let success = export(&metadata).unwrap();

        assert!(
            !success
                .diagnostics
                .iter()
                .any(|d| d.code == codes::SOURCE_NOT_IMPORTABLE),
            "unexpected: {:?}",
            success.diagnostics
        );
    }

    #[test]
    fn a_flood_of_export_findings_is_elided() {
        let mut builder = MetadataBuilder::new().catalog("layer");
        builder = builder.entity(EntityBuilder::new("orders").table_name("orders").build());
        for index in 0..crate::metadata::ossie::MAX_REPORTED_DIAGNOSTICS + 50 {
            builder = builder.entity(
                EntityBuilder::new(&format!("csl_{index}"))
                    .csl_source("pkg", "blk")
                    .build(),
            );
        }

        let success = export(&builder.build()).unwrap();

        assert_eq!(
            success.diagnostics.len(),
            crate::metadata::ossie::MAX_REPORTED_DIAGNOSTICS
        );
        let note = success.diagnostics.last().expect("the elision note");
        assert_eq!(note.code, codes::DIAGNOSTICS_ELIDED);
        assert!(note.message.contains("left out of this response"), "{}", note.message);
    }

    #[test]
    fn one_to_one_relationship_exports_with_its_join_type_recorded() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("a")
                    .table_name("a")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .relationship(
                        RelationshipBuilder::new("twin")
                            .join_type(JoinType::OneToOne)
                            .expr("a.id = b.id")
                            .from_entity("a")
                            .to_entity("b")
                            .build(),
                    )
                    .build(),
            )
            .entity(
                EntityBuilder::new("b")
                    .table_name("b")
                    .dimension(DimensionBuilder::new("id").expr("id").build())
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(success.counts.relationship_count, 1);
        assert_eq!(success.counts.excluded_relationship_count, 0);
        // declared orientation is kept; the type rides in the cardinality
        // and, for older importers, in the extension
        assert!(success.yaml.contains("from: a"));
        assert!(success.yaml.contains("to: b"));
        assert!(success.yaml.contains("cardinality: OneToOne"));
        assert_eq!(relationship_payload(&success.yaml)["join_type"], "one_to_one");

        // round trip: import restores the smdl join type
        let imported = crate::metadata::ossie::import::import(
            success.yaml.as_bytes(),
            &crate::metadata::ossie::import::ImportOptions {
                database: None,
                platform: "postgres".to_string(),
                existing_files: Vec::new(),
            },
        )
        .unwrap();
        let file = imported.files.iter().find(|f| f.relative_path == "a.smdl").unwrap();
        assert!(file.content.contains("type = \"one_to_one\""));
    }

    #[test]
    fn unresolved_csl_entity_is_excluded_with_cascade() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .relationship(
                        RelationshipBuilder::new("blocks")
                            .join_type(JoinType::ManyToOne)
                            .expr("orders.block_id = csl_entity.id")
                            .from_entity("orders")
                            .to_entity("csl_entity")
                            .build(),
                    )
                    .build(),
            )
            .entity(
                EntityBuilder::new("csl_entity")
                    .csl_source("pkg/analytics", "blk")
                    .measure(
                        MeasureBuilder::new("blocked_total")
                            .aggregation_type(AggregationType::Sum)
                            .expr("x")
                            .build(),
                    )
                    .build(),
            )
            .build();
        let success = export(&metadata).unwrap();
        assert_eq!(success.counts.dataset_count, 1);
        assert_eq!(success.counts.excluded_dataset_count, 1);
        assert_eq!(success.counts.excluded_metric_count, 1);
        assert_eq!(success.counts.excluded_relationship_count, 1);
        assert!(success.diagnostics.iter().any(|d| d.code == codes::CSL_ENTITY_EXCLUDED));
    }

    #[test]
    fn relationship_between_two_excluded_entities_counts_once() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(EntityBuilder::new("orders").table_name("orders").build())
            .entity(
                EntityBuilder::new("csl_a")
                    .csl_source("pkg", "a")
                    .relationship(
                        RelationshipBuilder::new("to_b")
                            .join_type(JoinType::ManyToOne)
                            .expr("csl_a.b_id = csl_b.id")
                            .from_entity("csl_a")
                            .to_entity("csl_b")
                            .build(),
                    )
                    .build(),
            )
            .entity(EntityBuilder::new("csl_b").csl_source("pkg", "b").build())
            .build();
        let success = export(&metadata).unwrap();
        assert_eq!(success.counts.excluded_relationship_count, 1);
        assert_eq!(
            success
                .diagnostics
                .iter()
                .filter(|d| d.code == codes::RELATIONSHIP_EXCLUDED)
                .count(),
            1
        );
    }

    #[test]
    fn resolved_csl_entity_exports_physical_source_with_ref() {
        let mut entity = EntityBuilder::new("csl_entity")
            .csl_source("pkg/analytics", "blk")
            .build();
        if let Some(EntitySource::CslBlock { resolution, .. }) = &mut entity.source {
            *resolution = Some(CslResolution::Resolved {
                schema_name: Some("public".into()),
                table_name: "blk_table".into(),
            });
        }
        let metadata = MetadataBuilder::new().catalog("layer").entity(entity).build();
        let success = export(&metadata).unwrap();
        assert!(success.yaml.contains("source: public.blk_table"));
        assert!(success.yaml.contains("pkg/analytics"));
    }

    #[test]
    fn colliding_names_are_qualified_with_original_recorded() {
        // a dataset's fields and metrics share one namespace; a model-scoped
        // metric must not repeat a dataset-scoped one
        let make_entity = |name: &str| {
            EntityBuilder::new(name)
                .table_name(name)
                .dimension(DimensionBuilder::new("status").expr("status").build())
                .measure(count_of("row_count", "id"))
                .measure(count_of("status", "status"))
                .build()
        };
        let mut orders = make_entity("orders");
        orders.measures.push(derived("row_count_x", "row_count"));
        orders.measures[2].name = "row_count".into();
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(orders)
            .entity(make_entity("customers"))
            .build();

        let success = export(&metadata).unwrap();

        let doc: serde_json::Value = serde_yaml_bw::from_str(&success.yaml).unwrap();
        let names = |metrics: &serde_json::Value| {
            metrics
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m["name"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        };
        // each dataset keeps its own `row_count`; `status` is a field there
        assert_eq!(names(&doc["datasets"][0]["metrics"]), ["row_count", "orders_status"]);
        assert_eq!(names(&doc["datasets"][1]["metrics"]), ["row_count", "customers_status"]);
        assert_eq!(names(&doc["metrics"]), ["orders_row_count"]);
        assert_eq!(
            doc["datasets"][0]["metrics"][1]["nonportable_extensions"][0]["data"]["original_name"],
            "status"
        );
        let renames: Vec<&Diagnostic> = success
            .diagnostics
            .iter()
            .filter(|d| d.code == codes::RENAMED_ON_COLLISION)
            .collect();
        assert_eq!(renames.len(), 3);
        assert!(renames.iter().all(|d| d.severity == Severity::Info), "{renames:?}");
        assert!(
            renames
                .iter()
                .all(|d| d.message.contains("re-import restores the original name")),
            "{renames:?}"
        );
        let says = |text: &str| renames.iter().any(|d| d.message.contains(text));
        assert!(
            says("a field or metric of dataset 'orders' already has the name 'status'"),
            "{renames:?}"
        );
        assert!(says("measure 'orders.row_count' holds 'row_count'"), "{renames:?}");
    }

    #[test]
    fn platform_dialect_exports_platform_specific_measure_syntax() {
        // A Snowflake `::` cast inside a measure expression: parsed with
        // the layer platform's dialect, exported instead of excluded.
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .platform("snowflake")
            .entity(
                EntityBuilder::new("orders")
                    .table_name("orders")
                    .measure(
                        MeasureBuilder::new("total_double")
                            .aggregation_type(AggregationType::Sum)
                            .expr("amount::DOUBLE")
                            .build(),
                    )
                    .build(),
            )
            .build();
        let success = export(&metadata).unwrap();
        assert_eq!(success.counts.metric_count, 1);
        assert_eq!(success.counts.excluded_metric_count, 0);
        assert!(success.yaml.contains("SUM(source.amount::DOUBLE)"));
    }

    #[test]
    fn layer_without_exportable_datasets_fails() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(EntityBuilder::new("csl_only").csl_source("pkg", "blk").build())
            .build();
        let failure = export(&metadata).unwrap_err();
        assert_eq!(failure.stage, ExportFailureStage::Generation);
        let leading = failure.diagnostics.first().expect("an error finding");
        assert_eq!(leading.severity, Severity::Error);
        assert_eq!(leading.code, codes::NOTHING_EXPORTABLE);
        assert!(
            failure.diagnostics.iter().any(|d| d.code == codes::CSL_ENTITY_EXCLUDED),
            "expected the exclusion warnings: {:?}",
            failure.diagnostics
        );
    }

    #[test]
    fn a_qualifier_that_is_not_an_identifier_is_quoted() {
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(
                EntityBuilder::new("Sales 2024")
                    .table_name("sales")
                    .dimension(DimensionBuilder::new("net").expr("amount - discount").build())
                    .measure(sum_of("total", "net"))
                    .measure(derived("twice", "total * 2"))
                    .build(),
            )
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(metric_sql(&success.yaml, "twice"), "SUM(\"Sales 2024\".net) * 2");
    }

    #[test]
    fn measure_expression_qualification() {
        let entity = EntityBuilder::new("orders").table_name("orders").build();
        let cases = [
            (Some(AggregationType::Sum), "amount", Some("SUM(source.amount)")),
            (
                Some(AggregationType::Sum),
                "price * qty",
                Some("SUM(source.price * source.qty)"),
            ),
            (
                Some(AggregationType::CountDistinct),
                "customer_id",
                Some("COUNT(DISTINCT source.customer_id)"),
            ),
            (
                Some(AggregationType::Max),
                "COALESCE(amount, 0)",
                Some("MAX(COALESCE(source.amount, 0))"),
            ),
            (Some(AggregationType::Median), "amount", Some("MEDIAN(source.amount)")),
            (None, "a / b", None),
        ];
        for (aggregation_type, expr, expected) in cases {
            let mut builder = MeasureBuilder::new("m").expr(expr);
            builder = match aggregation_type.clone() {
                Some(aggregation) => builder.aggregation_type(aggregation),
                None => builder.derived(),
            };
            let result = metric_expression(&entity, &builder.build(), &splicer(&entity), &mut Scope::Dataset).unwrap();
            assert_eq!(result.as_deref(), expected, "expr: {expr}");
        }
    }

    fn smdl_layer(content: &str) -> Metadata {
        let files = vec![("layer.smdl".to_string(), content.to_string())];
        crate::metadata::provider::MetadataProvider::layer_files_metadata(&files, "postgres").unwrap()
    }

    /// The access policy of a layer, span-free, one line per block.
    fn policy_summary(metadata: &Metadata) -> Vec<String> {
        let rules = |rules: &[crate::metadata::DomainEntityRule]| {
            rules
                .iter()
                .map(|rule| format!("{}={:?}", rule.entity, rule.fields))
                .collect::<Vec<_>>()
        };
        let filters = |filters: &[crate::metadata::DomainFilterDefinition]| {
            filters
                .iter()
                .map(|filter| format!("{}={} unfiltered {:?}", filter.name, filter.expr, filter.unfiltered))
                .collect::<Vec<_>>()
        };
        // the file name a block was authored in
        let file = |span: Option<crate::metadata::Span>| {
            let (index, _, _) = metadata.source_map.resolve(span.expect("span"))?;
            let path = metadata.source_map.path_at(index)?;
            Some(path.rsplit('/').next().unwrap_or(path).to_string())
        };
        let mut lines = Vec::new();
        for parameter in &metadata.connection_parameters {
            lines.push(format!(
                "parameter {} {:?} in {:?}",
                parameter.name,
                parameter.value_type,
                file(parameter.spans.def)
            ));
        }
        for template in &metadata.domain_templates {
            let parameters: Vec<_> = template.parameters.iter().map(|p| (&p.name, p.value_type)).collect();
            lines.push(format!(
                "template {} {parameters:?} {:?} {:?} in {:?}",
                template.name,
                rules(&template.entities),
                filters(&template.filters),
                file(template.spans.def)
            ));
        }
        if let Some(tenancy) = &metadata.tenancy {
            let overrides: Vec<_> = tenancy
                .row_filter
                .entity_overrides
                .iter()
                .map(|o| (&o.entity, &o.field))
                .collect();
            lines.push(format!(
                "tenancy {} {:?} {overrides:?} in {:?}",
                tenancy.row_filter.default_field,
                tenancy.row_filter.shared_entities,
                file(tenancy.spans.def)
            ));
        }
        for domain in &metadata.domains {
            let source = match &domain.source {
                DomainSource::Inline { entities, filters: f } => format!("{:?} {:?}", rules(entities), filters(f)),
                DomainSource::TemplateInstance { template, values } => {
                    let values: Vec<_> = values.iter().map(|v| (&v.parameter, &v.value)).collect();
                    format!("{template} {values:?}")
                }
            };
            lines.push(format!(
                "domain {} {:?} {:?} {source} in {:?}",
                domain.name,
                domain.label,
                domain.description,
                file(domain.spans.def)
            ));
        }
        lines.sort();
        lines
    }

    #[test]
    fn the_access_policy_round_trips_through_the_coginiti_extension() {
        for fixture in ["retail", "tenancy"] {
            let metadata = fixture_metadata(fixture);
            assert!(!metadata.domains.is_empty(), "{fixture} has domains");

            let success = export(&metadata).unwrap();

            // one warning per domain and for the tenancy, ahead of every other finding
            let leading = success
                .diagnostics
                .iter()
                .take_while(|d| d.code == codes::ACCESS_POLICY_NOT_PORTABLE)
                .collect::<Vec<_>>();
            assert_eq!(
                leading.len(),
                metadata.domains.len() + usize::from(metadata.tenancy.is_some()),
                "{fixture}"
            );
            assert!(leading.iter().all(|d| d.severity == Severity::Warning
                && d.message
                    .ends_with("; a Coginiti re-import restores it from the COGINITI extension")));
            assert_eq!(
                policy_summary(&reimported_metadata(&success.yaml)),
                policy_summary(&metadata),
                "{fixture}"
            );
        }
    }

    #[test]
    fn the_tenancy_warning_names_its_field() {
        let success = export(&fixture_metadata("tenancy")).unwrap();

        assert_eq!(
            success.diagnostics[0].message,
            "the layer's tenancy has no Ossie equivalent: a consumer of the document reads the rows of every \
             tenant, without the row filter on field 'tenant_id'; a Coginiti re-import restores it from the \
             COGINITI extension"
        );
    }

    #[test]
    fn a_policy_block_naming_an_excluded_entity_is_not_stashed() {
        let metadata = smdl_layer(
            r#"
entity "orders" {
  table_name = "orders"
  dimension "id" {
    type = "integer"
    expr = "id"
  }
  dimension "region" {
    type = "text"
    expr = "region"
  }
}

entity "staged" {
  csl_package = "pkg"
  csl_block   = "staged"
  dimension "name" {
    type = "text"
    expr = "name"
  }
}

domain "staged_only" {
  entity "staged" {}
}

domain "emea" {
  entity "orders" {}
  filter "emea_only" {
    expr = "orders.region = 'EMEA'"
  }
}

domain_template "by_name" {
  parameter "name" {
    type = "text"
  }
  entity "staged" {}
  filter "named" {
    expr = "staged.name = ${name}"
  }
}

domain "ada" {
  template = "by_name"
  values = {
    name = "Ada"
  }
}
"#,
        );

        let success = export(&metadata).unwrap();

        let warning = |domain: &str| {
            success
                .diagnostics
                .iter()
                .find(|d| d.code == codes::ACCESS_POLICY_NOT_PORTABLE && d.message.contains(&format!("'{domain}'")))
                .unwrap_or_else(|| panic!("no warning for {domain}"))
                .message
                .clone()
        };
        assert_eq!(
            warning("staged_only"),
            "domain 'staged_only' has no Ossie equivalent: a consumer of the document reads the model without \
             the domain's selection of entities and fields; it names entity 'staged', which was excluded, so a \
             Coginiti re-import does not restore it either"
        );
        assert_eq!(
            warning("ada"),
            "domain 'ada' has no Ossie equivalent: a consumer of the document reads the model without the \
             domain's selection of entities and fields (from its template) and without its filter 'named'; its \
             template 'by_name' is not stashed: it names entity 'staged', which was excluded, so a Coginiti \
             re-import does not restore it either"
        );
        assert!(warning("emea").ends_with(
            "and without its filter 'emea_only'; a Coginiti re-import restores it from the COGINITI extension"
        ));
        let reimported = reimported_metadata(&success.yaml);
        let domains: Vec<&str> = reimported.domains.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(domains, ["emea"]);
        assert!(reimported.domain_templates.is_empty());
    }

    #[test]
    fn connection_parameters_alone_stash_nothing() {
        let metadata = smdl_layer(
            r#"
connection_parameter "user_id" {
  type = "number"
}

entity "orders" {
  table_name = "orders"
  dimension "id" {
    type = "integer"
    expr = "id"
  }
}
"#,
        );

        let success = export(&metadata).unwrap();

        let doc: serde_json::Value = serde_yaml_bw::from_str(&success.yaml).unwrap();
        assert!(doc.get("nonportable_extensions").is_none(), "{}", success.yaml);
        assert!(success
            .diagnostics
            .iter()
            .all(|d| d.code != codes::ACCESS_POLICY_NOT_PORTABLE));
    }

    #[test]
    fn expressions_carry_the_platform_dialect_token_beside_ansi_sql() {
        let cases: [(&str, &[&str]); 4] = [
            ("teradata", &["TERADATA", "ANSI_SQL"]),
            ("ms fabric warehouse", &["MSSQL", "ANSI_SQL"]),
            ("snowflake", &["SNOWFLAKE", "ANSI_SQL"]),
            ("datafusion", &["ANSI_SQL"]),
        ];
        for (platform, expected) in cases {
            let metadata = MetadataBuilder::new()
                .catalog("layer")
                .platform(platform)
                .entity(
                    EntityBuilder::new("orders")
                        .table_name("orders")
                        .dimension(DimensionBuilder::new("id").expr("id").build())
                        .build(),
                )
                .build();

            let doc: serde_json::Value = serde_yaml_bw::from_str(&export(&metadata).unwrap().yaml).unwrap();

            let dialects: Vec<&str> = doc["datasets"][0]["fields"][0]["expression"]["nonportable_dialects"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry["dialect"].as_str().unwrap())
                .collect();
            assert_eq!(dialects, expected, "{platform}");
        }
    }

    fn cumulative(name: &str, base: &str, frame: CumulativeFrame) -> Measure {
        MeasureBuilder::new(name).cumulative(base, frame, "order_date").build()
    }

    /// `orders` with an `order_date` dimension over `date_sql`, on Snowflake,
    /// whose own dialect slot the cumulative metrics must stay out of.
    fn dated_orders(date_sql: &str, measures: Vec<Measure>) -> Metadata {
        let mut entity = EntityBuilder::new("orders").table_name("orders").dimension(
            DimensionBuilder::new("order_date")
                .data_type(DataType::Date)
                .expr(date_sql)
                .build(),
        );
        for measure in measures {
            entity = entity.measure(measure);
        }
        MetadataBuilder::new()
            .catalog("layer")
            .platform("snowflake")
            .entity(entity.build())
            .build()
    }

    /// An exported metric, model-scoped or dataset-scoped.
    fn exported_metric(yaml: &str, metric: &str) -> serde_json::Value {
        let doc: serde_json::Value = serde_yaml_bw::from_str(yaml).unwrap();
        let datasets = doc["datasets"].as_array().unwrap();
        doc["metrics"]
            .as_array()
            .into_iter()
            .chain(datasets.iter().filter_map(|d| d["metrics"].as_array()))
            .flatten()
            .find(|m| m["name"].as_str() == Some(metric))
            .unwrap_or_else(|| panic!("metric '{metric}' not exported:\n{yaml}"))
            .clone()
    }

    fn metric_dialects(yaml: &str, metric: &str) -> Vec<String> {
        exported_metric(yaml, metric)["expression"]["nonportable_dialects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["dialect"].as_str().unwrap().to_string())
            .collect()
    }

    fn metric_payload(yaml: &str, metric: &str) -> serde_json::Value {
        exported_metric(yaml, metric)["nonportable_extensions"][0]["data"].clone()
    }

    #[test]
    fn cumulative_measures_export_as_windows_in_the_ansi_slot() {
        let days = |count| CumulativeFrame::Rolling {
            count,
            unit: CumulativeUnit::Day,
        };
        let cases = [
            (
                cumulative("revenue_3d", "revenue", days(3)),
                "ORDER BY order_date RANGE BETWEEN INTERVAL '3' DAY PRECEDING AND CURRENT ROW",
            ),
            (
                cumulative(
                    "revenue_2w",
                    "revenue",
                    CumulativeFrame::Rolling {
                        count: 2,
                        unit: CumulativeUnit::Week,
                    },
                ),
                "ORDER BY order_date RANGE BETWEEN INTERVAL '14' DAY PRECEDING AND CURRENT ROW",
            ),
            (
                cumulative(
                    "revenue_1q",
                    "revenue",
                    CumulativeFrame::Rolling {
                        count: 1,
                        unit: CumulativeUnit::Quarter,
                    },
                ),
                "ORDER BY order_date RANGE BETWEEN INTERVAL '3' MONTH PRECEDING AND CURRENT ROW",
            ),
            (
                cumulative(
                    "revenue_1y",
                    "revenue",
                    CumulativeFrame::Rolling {
                        count: 1,
                        unit: CumulativeUnit::Year,
                    },
                ),
                "ORDER BY order_date RANGE BETWEEN INTERVAL '1' YEAR PRECEDING AND CURRENT ROW",
            ),
            (
                cumulative(
                    "revenue_mtd",
                    "revenue",
                    CumulativeFrame::ToDate(CumulativeGrain::Month),
                ),
                "PARTITION BY DATE_TRUNC('month', order_date) ORDER BY order_date \
                 ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW",
            ),
            (
                cumulative(
                    "orders_total",
                    "order_count",
                    CumulativeFrame::ToDate(CumulativeGrain::All),
                ),
                "ORDER BY order_date ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW",
            ),
        ];
        for (measure, window) in cases {
            let name = measure.name.clone();
            let base_sql = match name.as_str() {
                "orders_total" => "COUNT(source.id)",
                _ => "SUM(source.amount)",
            };
            let metadata = dated_orders(
                "order_date",
                vec![sum_of("revenue", "amount"), count_of("order_count", "id"), measure],
            );

            let success = export(&metadata).unwrap();

            assert_eq!(success.counts.excluded_metric_count, 0, "{name}");
            assert_eq!(
                metric_sql(&success.yaml, &name),
                format!("SUM({base_sql}) OVER ({window})"),
                "{name}"
            );
            assert_eq!(metric_dialects(&success.yaml, &name), ["ANSI_SQL"], "{name}");
            assert!(
                exported_metric(&success.yaml, &name)["expression"].get("sql").is_none(),
                "{name}"
            );
            assert_eq!(
                metric_dialects(&success.yaml, "revenue"),
                ["SNOWFLAKE", "ANSI_SQL"],
                "{name}"
            );
            assert_eq!(approximated_items(&success), [name.as_str()], "{name}");
        }
    }

    #[test]
    fn cumulative_measure_warns_that_it_is_exact_only_grouped_by_its_time_dimension() {
        let metadata = dated_orders(
            "order_date",
            vec![
                sum_of("revenue", "amount"),
                cumulative(
                    "revenue_mtd",
                    "revenue",
                    CumulativeFrame::ToDate(CumulativeGrain::Month),
                ),
            ],
        );

        let success = export(&metadata).unwrap();

        let warning = success
            .diagnostics
            .iter()
            .find(|d| d.code == codes::MEASURE_APPROXIMATED)
            .expect("cumulative measure is approximated");
        assert_eq!(warning.item.as_deref(), Some("revenue_mtd"));
        assert!(
            warning
                .message
                .contains("exact only for a consumer that groups by 'order_date' alone"),
            "{}",
            warning.message
        );
    }

    #[test]
    fn cumulative_measures_round_trip_through_the_coginiti_extension() {
        let metadata = dated_orders(
            "order_date",
            vec![
                sum_of("revenue", "amount"),
                cumulative(
                    "revenue_3d",
                    "revenue",
                    CumulativeFrame::Rolling {
                        count: 3,
                        unit: CumulativeUnit::Day,
                    },
                ),
                cumulative(
                    "revenue_1m",
                    "revenue",
                    CumulativeFrame::Rolling {
                        count: 1,
                        unit: CumulativeUnit::Month,
                    },
                ),
                cumulative(
                    "revenue_mtd",
                    "revenue",
                    CumulativeFrame::ToDate(CumulativeGrain::Month),
                ),
            ],
        );

        let success = export(&metadata).unwrap();

        let payload = metric_payload(&success.yaml, "revenue_3d");
        assert_eq!(
            payload["cumulative"],
            serde_json::json!({"base": "revenue", "window": "3 days", "time_dimension": "order_date"})
        );
        // dataset-scoped: the dataset that declares the metric anchors it
        assert!(payload.get("entity").is_none(), "{payload}");
        assert_eq!(
            metric_payload(&success.yaml, "revenue_1m")["cumulative"],
            serde_json::json!({"base": "revenue", "window": "1 month", "time_dimension": "order_date"})
        );
        assert_eq!(
            metric_payload(&success.yaml, "revenue_mtd")["cumulative"],
            serde_json::json!({"base": "revenue", "grain_to_date": "month", "time_dimension": "order_date"})
        );

        let content = reimport(&success.yaml);
        let rolling = measure_block(&content, "revenue_3d");
        assert!(rolling.contains("expr = \"revenue\""), "{rolling}");
        assert!(rolling.contains("window = \"3 days\""), "{rolling}");
        assert!(rolling.contains("time_dimension = \"order_date\""), "{rolling}");
        assert!(!rolling.contains("aggregation_type"), "{rolling}");
        let one_unit = measure_block(&content, "revenue_1m");
        assert!(one_unit.contains("window = \"1 month\""), "{one_unit}");
        let to_date = measure_block(&content, "revenue_mtd");
        assert!(to_date.contains("grain_to_date = \"month\""), "{to_date}");
        assert!(!to_date.contains("window"), "{to_date}");
    }

    #[test]
    fn cumulative_measure_declared_before_its_base_round_trips() {
        let metadata = dated_orders(
            "order_date",
            vec![
                cumulative(
                    "revenue_mtd",
                    "revenue",
                    CumulativeFrame::ToDate(CumulativeGrain::Month),
                ),
                sum_of("revenue", "amount"),
            ],
        );

        let success = export(&metadata).unwrap();

        let content = reimport(&success.yaml);
        assert!(measure_block(&content, "revenue").contains("aggregation_type = \"sum\""));
        assert!(measure_block(&content, "revenue_mtd").contains("grain_to_date = \"month\""));
    }

    #[test]
    fn cumulative_measure_folds_a_filtered_base_and_names_its_time_dimension() {
        let base = MeasureBuilder::new("paid_revenue")
            .aggregation_type(AggregationType::Sum)
            .expr("amount")
            .filter("status = 'paid'")
            .build();
        let metadata = dated_orders(
            "CAST(created_at AS DATE)",
            vec![
                base,
                cumulative(
                    "paid_ytd",
                    "paid_revenue",
                    CumulativeFrame::ToDate(CumulativeGrain::Year),
                ),
            ],
        );

        let success = export(&metadata).unwrap();

        assert_eq!(
            metric_sql(&success.yaml, "paid_ytd"),
            "SUM(SUM(CASE WHEN source.status = 'paid' THEN source.amount END)) OVER (\
             PARTITION BY DATE_TRUNC('year', order_date) \
             ORDER BY order_date ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)"
        );
        let content = reimport(&success.yaml);
        assert!(measure_block(&content, "paid_revenue").contains("filter = \"status = 'paid'\""));
        assert!(measure_block(&content, "paid_ytd").contains("grain_to_date = \"year\""));
    }

    /// Its base reads another entity, so the window is model-scoped with it.
    #[test]
    fn cumulative_measure_over_a_base_reaching_another_entity_is_model_scoped() {
        let base = MeasureBuilder::new("emea_revenue")
            .aggregation_type(AggregationType::Sum)
            .expr("amount")
            .filter("customers.region = 'EMEA'")
            .build();
        let orders = EntityBuilder::new("orders")
            .table_name("orders")
            .dimension(
                DimensionBuilder::new("order_date")
                    .data_type(DataType::Date)
                    .expr("order_date")
                    .build(),
            )
            .dimension(DimensionBuilder::new("amount").expr("amount").build())
            .dimension(DimensionBuilder::new("customer_id").expr("customer_id").build())
            .measure(cumulative(
                "emea_mtd",
                "emea_revenue",
                CumulativeFrame::ToDate(CumulativeGrain::Month),
            ))
            .measure(base)
            .relationship(
                RelationshipBuilder::new("customer")
                    .from_entity("orders")
                    .to_entity("customers")
                    .expr("orders.customer_id = customers.id")
                    .join_type(JoinType::ManyToOne)
                    .build(),
            )
            .build();
        let customers = EntityBuilder::new("customers")
            .table_name("customers")
            .dimension(DimensionBuilder::new("id").expr("id").build())
            .dimension(DimensionBuilder::new("region").expr("region").build())
            .build();
        let metadata = MetadataBuilder::new()
            .catalog("layer")
            .entity(orders)
            .entity(customers)
            .build();

        let success = export(&metadata).unwrap();

        assert_eq!(
            metric_sql(&success.yaml, "emea_mtd"),
            "SUM(SUM(CASE WHEN customers.region = 'EMEA' THEN orders.amount END)) OVER (\
             PARTITION BY DATE_TRUNC('month', orders.order_date) ORDER BY orders.order_date \
             ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)"
        );
        assert_eq!(metric_payload(&success.yaml, "emea_mtd")["entity"], "orders");
        let content = reimport(&success.yaml);
        assert!(measure_block(&content, "emea_mtd").contains("grain_to_date = \"month\""));
    }

    #[test]
    fn derived_measure_over_a_cumulative_measure_is_excluded() {
        let metadata = dated_orders(
            "order_date",
            vec![
                sum_of("revenue", "amount"),
                cumulative(
                    "revenue_mtd",
                    "revenue",
                    CumulativeFrame::ToDate(CumulativeGrain::Month),
                ),
                derived("mtd_share", "revenue / revenue_mtd"),
            ],
        );

        let success = export(&metadata).unwrap();

        assert_eq!(
            exclusion_message(&success, "mtd_share"),
            "measure 'orders.mtd_share' was excluded: it references cumulative measure 'orders.revenue_mtd', \
             which a derived measure cannot use"
        );
    }

    /// `accounts`, a balance per account and date, plus `extra` entities.
    fn balances(measures: Vec<Measure>, extra: Vec<Entity>) -> Metadata {
        let mut entity = EntityBuilder::new("accounts")
            .table_name("account_balances")
            .dimension(
                DimensionBuilder::new("balance_date")
                    .data_type(DataType::Date)
                    .expr("balance_date")
                    .build(),
            )
            .dimension(DimensionBuilder::new("account_id").expr("account_id").build());
        for measure in measures {
            entity = entity.measure(measure);
        }
        let mut metadata = MetadataBuilder::new().catalog("layer").entity(entity.build());
        for entity in extra {
            metadata = metadata.entity(entity);
        }
        metadata.build()
    }

    fn balance(name: &str, window_choice: WindowChoice, window_groupings: &[&str]) -> Measure {
        MeasureBuilder::new(name)
            .aggregation_type(AggregationType::Sum)
            .expr("balance")
            .non_additive("balance_date", window_choice, window_groupings)
            .build()
    }

    #[test]
    fn non_additive_measure_exports_its_plain_aggregate_and_warns() {
        let metadata = balances(vec![balance("ending_balance", WindowChoice::Last, &[])], vec![]);

        let success = export(&metadata).unwrap();

        assert_eq!(metric_sql(&success.yaml, "ending_balance"), "SUM(source.balance)");
        assert_eq!(
            metric_payload(&success.yaml, "ending_balance")["non_additive"],
            serde_json::json!({"dimension": "balance_date", "window_choice": "last"})
        );
        let warnings: Vec<&Diagnostic> = success
            .diagnostics
            .iter()
            .filter(|d| d.code == codes::MEASURE_APPROXIMATED)
            .collect();
        assert_eq!(warnings.len(), 1, "{warnings:#?}");
        assert_eq!(warnings[0].item.as_deref(), Some("ending_balance"));
        assert_eq!(
            warnings[0].message,
            "measure 'accounts.ending_balance' was exported as its plain aggregate, which adds up every \
             'balance_date'; the numbers are exact only for a consumer that groups by 'balance_date' (the \
             non_additive block is preserved in the COGINITI extension)"
        );
    }

    #[test]
    fn non_additive_measures_round_trip_through_the_coginiti_extension() {
        let filtered = MeasureBuilder::new("a_ending_balance")
            .aggregation_type(AggregationType::Sum)
            .expr("balance")
            .filter("account_id LIKE 'A%'")
            .non_additive("balance_date", WindowChoice::Last, &[])
            .build();
        let metadata = balances(
            vec![
                balance("ending_balance", WindowChoice::Last, &[]),
                balance("opening_balance", WindowChoice::First, &["account_id"]),
                filtered,
            ],
            vec![],
        );

        let success = export(&metadata).unwrap();

        assert_eq!(
            metric_payload(&success.yaml, "opening_balance")["non_additive"],
            serde_json::json!({
                "dimension": "balance_date",
                "window_choice": "first",
                "window_groupings": ["account_id"]
            })
        );
        let content = reimport(&success.yaml);
        let ending = measure_block(&content, "ending_balance");
        for line in [
            "aggregation_type = \"sum\"",
            "expr = \"balance\"",
            "non_additive {",
            "dimension = \"balance_date\"",
            "window_choice = \"last\"",
        ] {
            assert!(ending.contains(line), "{line}:\n{ending}");
        }
        assert!(!ending.contains("window_groupings"), "{ending}");
        let opening = measure_block(&content, "opening_balance");
        assert!(opening.contains("window_choice = \"first\""), "{opening}");
        // hcl-rs writes one array item per line.
        let groupings = opening.split("window_groupings = [").nth(1).map(str::trim_start);
        assert!(
            groupings.is_some_and(|rest| rest.starts_with("\"account_id\"")),
            "{opening}"
        );
        let filtered = measure_block(&content, "a_ending_balance");
        assert!(filtered.contains("filter = \"account_id LIKE 'A%'\""), "{filtered}");
        assert!(filtered.contains("window_choice = \"last\""), "{filtered}");
    }

    #[test]
    fn derived_measure_over_a_non_additive_measure_is_excluded() {
        let customers = EntityBuilder::new("customers")
            .table_name("customers")
            .dimension(DimensionBuilder::new("segment").expr("segment").build())
            .measure(derived("customer_balance", "accounts.ending_balance"))
            .build();
        let metadata = balances(
            vec![
                balance("ending_balance", WindowChoice::Last, &[]),
                balance("opening_balance", WindowChoice::First, &[]),
                derived("balance_change", "ending_balance - opening_balance"),
            ],
            vec![customers],
        );

        let success = export(&metadata).unwrap();

        assert_eq!(
            exclusion_message(&success, "balance_change"),
            "measure 'accounts.balance_change' was excluded: it references non-additive measure \
             'accounts.ending_balance', whose plain aggregate would add up every 'balance_date'"
        );
        assert_eq!(
            exclusion_message(&success, "customer_balance"),
            "measure 'customers.customer_balance' was excluded: it references non-additive measure \
             'accounts.ending_balance', whose plain aggregate would add up every 'balance_date'"
        );
    }
}
