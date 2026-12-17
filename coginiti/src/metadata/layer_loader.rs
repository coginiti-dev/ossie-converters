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

//! Loading the `.smdl` files of one layer into [`Metadata`], with every
//! load-time check: entities, relationships, domains and their templates,
//! connection parameters and tenancy. Pure: it takes the file contents and
//! reads no files, calls no host and caches nothing.

use super::provider::{MetadataProvider, MetadataProviderError, MetadataProviderResult, SourceDiagnostic};
use crate::metadata::connection_reference::{
    connection_reference_name, connection_references, is_connection_parameter_name, with_neutral_connection_references,
};
use crate::metadata::non_additive::resolve_non_additive;
use crate::metadata::smdl::*;
use crate::metadata::types::*;
use crate::metadata::SourceMap;
use crate::sql::platform::PlatformDialect;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// The `.smdl` files of one layer, parsed and with every entity converted,
/// before the layer-wide checks. The load path resolves CSL sources between
/// [`ParsedLayer::parse`] and [`ParsedLayer::assemble`]; the importer's
/// self-check, which has no Team host, goes straight on.
pub(super) struct ParsedLayer {
    pub(super) entities: Vec<Entity>,
    /// `(name, block, file name)` in file order.
    pub(super) domains: Vec<(String, SmdlDomain, String)>,
    pub(super) domain_templates: Vec<(String, SmdlDomainTemplate, String)>,
    pub(super) domain_template_files: HashMap<String, String>,
    pub(super) tenancy: Option<SmdlTenancy>,
    pub(super) connection_parameters: Vec<ConnectionParameterDefinition>,
    pub(super) source_map: SourceMap,
}

impl ParsedLayer {
    pub(super) fn parse(files: &[(String, String)]) -> MetadataProviderResult<Self> {
        let mut all_entities = Vec::new();
        let mut all_domains = Vec::new();
        let mut all_domain_templates = Vec::new();
        let mut entity_file_map: HashMap<String, String> = HashMap::new();
        let mut domain_file_map: HashMap<String, String> = HashMap::new();
        let mut domain_template_file_map: HashMap<String, String> = HashMap::new();
        let mut tenancy_block: Option<(SmdlTenancy, String)> = None;
        let mut connection_parameters: Vec<ConnectionParameterDefinition> = Vec::new();
        let mut source_map = SourceMap::default();

        for (relative_path, file_content) in files {
            let file_name = std::path::Path::new(&relative_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(relative_path);

            let file_spans = source_map.add_file(relative_path.clone(), file_content.clone());
            let smdl_file = SmdlFile::parse(file_content, &file_spans).map_err(|e| {
                let span = e.span;
                let message = e.to_string();
                MetadataProviderError::SmdlParseError {
                    file: file_name.to_string(),
                    source: Box::new(e),
                    span,
                    diagnostic: span.and_then(|span| SourceDiagnostic::at(&source_map, span, &message)),
                }
            })?;

            // A layer declares its tenancy once. The parser records every block
            // it sees, because a file is only part of a layer; this is the one
            // place that sees them all.
            for smdl_tenancy in smdl_file.tenancy {
                if let Some((_, first_file)) = &tenancy_block {
                    let where_ = if first_file == relative_path {
                        format!("declared twice in '{}'", relative_path)
                    } else {
                        format!("declared in '{}' and '{}'", first_file, relative_path)
                    };
                    return Err(annotate_error(
                        invalid_tenancy_policy_for_span(
                            &source_map,
                            Some(smdl_tenancy.def_span),
                            format!("duplicate tenancy policy: {where_}. A layer declares its tenancy once."),
                        ),
                        &source_map,
                    ));
                }
                tenancy_block = Some((smdl_tenancy, relative_path.clone()));
            }

            for smdl_parameter in smdl_file.connection_parameters.values() {
                let parameter = convert_smdl_connection_parameter(smdl_parameter, &source_map, &connection_parameters)
                    .map_err(|err| annotate_error(err, &source_map))?;
                connection_parameters.push(parameter);
            }

            for (entity_name, smdl_entity) in smdl_file.entities {
                if let Some(existing_file) = entity_file_map.get(&entity_name) {
                    return Err(MetadataProviderError::DuplicateEntity {
                        name: entity_name,
                        files: vec![existing_file.clone(), file_name.to_string()],
                    });
                }

                entity_file_map.insert(entity_name.clone(), file_name.to_string());

                let entity = MetadataProvider::convert_smdl_entity(&entity_name, &smdl_entity, file_name)
                    .map_err(|err| annotate_error(err, &source_map))?;
                all_entities.push(entity);
            }

            for (domain_name, smdl_domain) in smdl_file.domains {
                if let Some(existing_file) = domain_file_map.get(&domain_name) {
                    return Err(MetadataProviderError::DuplicateDomain {
                        name: domain_name,
                        files: vec![existing_file.clone(), file_name.to_string()],
                    });
                }

                domain_file_map.insert(domain_name.clone(), file_name.to_string());
                all_domains.push((domain_name, smdl_domain, file_name.to_string()));
            }

            for (template_name, smdl_template) in smdl_file.domain_templates {
                if let Some(existing_file) = domain_template_file_map.get(&template_name) {
                    return Err(MetadataProviderError::DuplicateDomainTemplate {
                        name: template_name,
                        files: vec![existing_file.clone(), file_name.to_string()],
                    });
                }

                domain_template_file_map.insert(template_name.clone(), file_name.to_string());
                all_domain_templates.push((template_name, smdl_template, file_name.to_string()));
            }
        }

        Ok(ParsedLayer {
            entities: all_entities,
            domains: all_domains,
            domain_templates: all_domain_templates,
            domain_template_files: domain_template_file_map,
            tenancy: tenancy_block.map(|(tenancy, _)| tenancy),
            connection_parameters,
            source_map,
        })
    }

    /// The layer-wide checks — relationships, domains and their templates,
    /// tenancy — and the metadata they pass.
    pub(super) fn assemble(
        self,
        version: &str,
        name: &str,
        label: &str,
        platform: &str,
    ) -> MetadataProviderResult<Metadata> {
        let ParsedLayer {
            entities: all_entities,
            domains: all_domains,
            domain_templates: all_domain_templates,
            domain_template_files: domain_template_file_map,
            tenancy: tenancy_block,
            connection_parameters,
            source_map,
        } = self;

        // Validate all relationship references
        MetadataProvider::validate_relationships(&all_entities)?;

        for (domain_name, smdl_domain, file_name) in &all_domains {
            if domain_template_file_map.contains_key(domain_name) {
                return Err(annotate_error(
                    MetadataProviderError::InvalidDomainDefinition {
                        file: file_name.clone(),
                        message: format!(
                            "domain '{}' conflicts with a domain_template of the same name",
                            domain_name
                        ),
                        span: Some(smdl_domain.name.span),
                        diagnostic: None,
                    },
                    &source_map,
                ));
            }
        }

        let domain_templates = all_domain_templates
            .iter()
            .map(|(name, smdl_template, file_name)| {
                MetadataProvider::convert_smdl_domain_template(name, smdl_template, file_name, &all_entities)
            })
            .collect::<MetadataProviderResult<Vec<_>>>()
            .map_err(|err| annotate_error(err, &source_map))?;

        let domains = all_domains
            .iter()
            .map(|(name, smdl_domain, file_name)| {
                MetadataProvider::convert_smdl_domain(
                    name,
                    smdl_domain,
                    file_name,
                    &all_entities,
                    &domain_templates,
                    DEFAULT_SCHEMA_NAME,
                )
            })
            .collect::<MetadataProviderResult<Vec<_>>>()
            .map_err(|err| annotate_error(err, &source_map))?;

        let _normalized_domains = normalize_domains(&domains, &domain_templates, platform, &source_map)
            .map_err(|err| annotate_error(err, &source_map))?;

        let tenancy = tenancy_block
            .map(|smdl_tenancy| convert_tenancy(&smdl_tenancy, &all_entities, &source_map))
            .transpose()
            .map_err(|err| annotate_error(err, &source_map))?;

        // Create the metadata structure using the constructor to build the graph
        Ok(Metadata::new(
            version,
            name,
            label,
            DEFAULT_SCHEMA_NAME,
            platform,
            all_entities,
            domains,
            domain_templates,
            Arc::new(source_map),
        )
        .with_tenancy(tenancy)
        .with_connection_parameters(connection_parameters))
    }
}

impl MetadataProvider {
    /// Run the load-time validation of `get_metadata` over in-memory
    /// `(relative_path, content)` files, without a reader and without CSL
    /// resolution (CSL refs stay unresolved, which is a valid loaded
    /// state).
    ///
    /// Used by the Ossie importer's self-check so that anything this
    /// provider would reject when the layer is later loaded — entity
    /// conversion errors, invalid synonyms, dangling relationship
    /// references, domains, domain templates, connection parameters and
    /// tenancy — fails at import time instead of at first use. `platform`
    /// is the layer's: domain filters are parsed in its dialect, or in
    /// DataFusion's when it is not a registered platform.
    ///
    /// Stricter than `get_metadata` in one respect: entity names collide
    /// case-insensitively. These files become catalog assets, and the catalog
    /// compares asset names without case, so two entities that differ only by
    /// case cannot both live there. It is the rule `check_names` already
    /// applies inside one document, extended to the layer the import joins.
    pub fn validate_layer_files(files: &[(String, String)], platform: &str) -> MetadataProviderResult<()> {
        // Build the graph the way the real load does, so graph construction
        // cannot be the first place a generated model fails.
        Self::layer_files_metadata(files, platform).map(|_| ())
    }

    /// Parse and convert layer files into a `Metadata`, with the same checks
    /// `validate_layer_files` applies. Lets a test query-validate a generated
    /// model the way the engine will.
    pub fn layer_files_metadata(files: &[(String, String)], platform: &str) -> MetadataProviderResult<Metadata> {
        let mut entity_file_map: HashMap<String, String> = HashMap::new();
        for (relative_path, file_content) in files {
            let mut source_map = SourceMap::default();
            let file_spans = source_map.add_file(relative_path.clone(), file_content.clone());
            let smdl_file = SmdlFile::parse(file_content, &file_spans).map_err(|e| {
                let span = e.span;
                MetadataProviderError::SmdlParseError {
                    file: relative_path.clone(),
                    span,
                    source: Box::new(e),
                    diagnostic: None,
                }
            })?;

            for entity_name in smdl_file.entities.keys() {
                // The key is lowercase: the two file paths in the error show
                // the caller which entity the new one collides with.
                if let Some(existing_file) = entity_file_map.get(&entity_name.to_lowercase()) {
                    return Err(MetadataProviderError::DuplicateEntity {
                        name: entity_name.clone(),
                        files: vec![existing_file.clone(), relative_path.clone()],
                    });
                }
                entity_file_map.insert(entity_name.to_lowercase(), relative_path.clone());
            }
        }

        // No environment resolves to an empty platform; the importer parses with
        // the generic dialect then, so a templated domain checks under DataFusion
        // instead of refusing a layer the engine loads.
        let platform = match crate::sql::platform::platform_for(platform) {
            Ok(_) => platform,
            Err(_) => "datafusion",
        };
        ParsedLayer::parse(files)?.assemble("0", "layer-validation", "", platform)
    }

    /// Convert SMDL entity to internal Entity type
    ///
    /// This method performs the complex transformation from the raw SMDL entity
    /// structure to the internal Entity representation used throughout the system.
    /// It handles data type parsing, validation, and error reporting.
    ///
    /// # Arguments
    /// * `name` - Entity name from the SMDL file
    /// * `smdl_entity` - Parsed SMDL entity structure
    /// * `file_name` - Source file name for error reporting
    ///
    /// # Returns
    /// * `Ok(Entity)` - Successfully converted entity
    /// * `Err(MetadataProviderError)` - Invalid data types or malformed entity
    pub(super) fn convert_smdl_entity(
        name: &str,
        smdl_entity: &SmdlEntity,
        file_name: &str,
    ) -> MetadataProviderResult<Entity> {
        let mut dimensions = Vec::new();
        let mut measures = Vec::new();
        let mut relationships = Vec::new();

        let entity_synonyms: Vec<String> = smdl_entity.synonyms.iter().map(|s| s.value.clone()).collect();
        let primary_key: Vec<String> = smdl_entity.primary_key.iter().map(|s| s.value.clone()).collect();

        validate_synonyms(&smdl_entity.synonyms, &format!("entity '{}'", name), file_name)?;

        for (attr, value) in [
            ("csl_package", &smdl_entity.csl_package),
            ("csl_block", &smdl_entity.csl_block),
        ] {
            if let Some(spanned) = value {
                let trimmed = spanned.value.trim();
                if trimmed.is_empty() {
                    return Err(MetadataProviderError::InvalidEntityDefinition {
                        file: file_name.to_string(),
                        message: format!("entity '{}': {} must not be empty", name, attr),
                        span: Some(spanned.span),
                        diagnostic: None,
                    });
                }
                // The value is stored, memoized, and sent to the host as-is,
                // so padding must not pass validation.
                if trimmed != spanned.value {
                    return Err(MetadataProviderError::InvalidEntityDefinition {
                        file: file_name.to_string(),
                        message: format!(
                            "entity '{}': {} must not have leading or trailing whitespace",
                            name, attr
                        ),
                        span: Some(spanned.span),
                        diagnostic: None,
                    });
                }
            }
        }

        // csl_package and csl_block address one block together. One without
        // the other is unresolvable.
        match (&smdl_entity.csl_package, &smdl_entity.csl_block) {
            (Some(csl_package), None) => {
                return Err(MetadataProviderError::InvalidEntityDefinition {
                    file: file_name.to_string(),
                    message: format!("entity '{}': csl_package requires csl_block", name),
                    span: Some(csl_package.span),
                    diagnostic: None,
                });
            }
            (None, Some(csl_block)) => {
                return Err(MetadataProviderError::InvalidEntityDefinition {
                    file: file_name.to_string(),
                    message: format!("entity '{}': csl_block requires csl_package", name),
                    span: Some(csl_block.span),
                    diagnostic: None,
                });
            }
            _ => {}
        }

        // A CSL block source and another source kind is a hard error, not a
        // silent precedence. A precedence would hide which source backs the
        // entity.
        if let Some(csl_block) = &smdl_entity.csl_block {
            if smdl_entity.table_name.is_some() || smdl_entity.query.is_some() {
                return Err(MetadataProviderError::InvalidEntityDefinition {
                    file: file_name.to_string(),
                    message: format!(
                        "entity '{}': csl_block is mutually exclusive with table_name and query",
                        name
                    ),
                    span: Some(csl_block.span),
                    diagnostic: None,
                });
            }
        }

        // Validate schema_name usage: it is only meaningful alongside a
        // physical table. A schema without a table has nothing to qualify, and
        // a schema with a query is contradictory since query entities carry no
        // physical table reference. For a CSL source the schema comes from the
        // block's publication, so the `requires table_name` arm below rejects
        // schema_name there too.
        if smdl_entity.schema_name.is_some() {
            if smdl_entity.query.is_some() {
                return Err(MetadataProviderError::InvalidEntityDefinition {
                    file: file_name.to_string(),
                    message: format!(
                        "entity '{}': schema_name is only valid with table_name, not query",
                        name
                    ),
                    span: smdl_entity.schema_name.as_ref().map(|s| s.span),
                    diagnostic: None,
                });
            }
            if smdl_entity.table_name.is_none() {
                return Err(MetadataProviderError::InvalidEntityDefinition {
                    file: file_name.to_string(),
                    message: format!("entity '{}': schema_name requires table_name", name),
                    span: smdl_entity.schema_name.as_ref().map(|s| s.span),
                    diagnostic: None,
                });
            }
        }

        // Convert dimensions
        for (dim_name, smdl_dim) in &smdl_entity.dimensions {
            let synonyms: Vec<String> = smdl_dim.synonyms.iter().map(|s| s.value.clone()).collect();
            validate_synonyms(
                &smdl_dim.synonyms,
                &format!("dimension '{}.{}'", name, dim_name),
                file_name,
            )?;

            let data_type = parse_data_type(&smdl_dim.data_type.value).map_err(|e| {
                MetadataProviderError::InvalidEntityDefinition {
                    file: file_name.to_string(),
                    message: format!("Invalid dimension '{}' data type: {}", dim_name, e),
                    span: Some(smdl_dim.data_type.span),
                    diagnostic: None,
                }
            })?;

            dimensions.push(Dimension {
                name: dim_name.clone(),
                label: smdl_dim.label.as_ref().map(|s| s.value.clone()),
                synonyms,
                data_type,
                expr: smdl_dim.expr.value.clone(),
                description: smdl_dim.description.as_ref().map(|s| s.value.clone()),
                hidden: smdl_dim.hidden.as_ref().map(|s| s.value).unwrap_or(false),
                spans: DimensionSpans {
                    def: Some(smdl_dim.def_span),
                    label: smdl_dim.label.as_ref().map(|s| s.span),
                    data_type: Some(smdl_dim.data_type.span),
                    expr: Some(smdl_dim.expr.span),
                    description: smdl_dim.description.as_ref().map(|s| s.span),
                    synonyms: smdl_dim.synonyms.iter().map(|s| s.span).collect(),
                    hidden: smdl_dim.hidden.as_ref().map(|s| s.span),
                },
            });
        }

        // Convert measures
        for (measure_name, smdl_measure) in &smdl_entity.measures {
            let synonyms: Vec<String> = smdl_measure.synonyms.iter().map(|s| s.value.clone()).collect();
            validate_synonyms(
                &smdl_measure.synonyms,
                &format!("measure '{}.{}'", name, measure_name),
                file_name,
            )?;

            let data_type = parse_data_type(&smdl_measure.data_type.value).map_err(|e| {
                MetadataProviderError::InvalidEntityDefinition {
                    file: file_name.to_string(),
                    message: format!("Invalid measure '{}' data type: {}", measure_name, e),
                    span: Some(smdl_measure.data_type.span),
                    diagnostic: None,
                }
            })?;

            let aggregation_type = smdl_measure
                .aggregation_type
                .as_ref()
                .map(|s| parse_aggregation_type(&s.value))
                .transpose()
                .map_err(|e| MetadataProviderError::InvalidEntityDefinition {
                    file: file_name.to_string(),
                    message: format!("Invalid measure '{}' aggregation type: {}", measure_name, e),
                    span: smdl_measure.aggregation_type.as_ref().map(|s| s.span),
                    diagnostic: None,
                })?;

            let kind = resolve_measure_kind(
                name,
                measure_name,
                smdl_measure,
                aggregation_type,
                smdl_entity.time_dimension.as_ref(),
                &dimensions,
                file_name,
            )?;

            // Derived measures (no aggregation_type) cannot have filters.
            // Filters should be applied to the referenced measures instead.
            if matches!(kind, MeasureKind::Derived) && smdl_measure.filter.is_some() {
                return Err(MetadataProviderError::InvalidEntityDefinition {
                    file: file_name.to_string(),
                    message: format!(
                        "Derived measure '{}' cannot have a filter. \
                         Apply filters to the referenced measures instead.",
                        measure_name
                    ),
                    span: smdl_measure.filter.as_ref().map(|s| s.span),
                    diagnostic: None,
                });
            }

            measures.push(Measure {
                name: measure_name.clone(),
                label: smdl_measure.label.as_ref().map(|s| s.value.clone()),
                synonyms,
                data_type,
                expr: smdl_measure.expr.value.clone(),
                kind,
                description: smdl_measure.description.as_ref().map(|s| s.value.clone()),
                hidden: smdl_measure.hidden.as_ref().map(|s| s.value).unwrap_or(false),
                filter: smdl_measure.filter.as_ref().map(|s| s.value.clone()),
                spans: MeasureSpans {
                    def: Some(smdl_measure.def_span),
                    label: smdl_measure.label.as_ref().map(|s| s.span),
                    data_type: Some(smdl_measure.data_type.span),
                    expr: Some(smdl_measure.expr.span),
                    aggregation_type: smdl_measure.aggregation_type.as_ref().map(|s| s.span),
                    description: smdl_measure.description.as_ref().map(|s| s.span),
                    synonyms: smdl_measure.synonyms.iter().map(|s| s.span).collect(),
                    hidden: smdl_measure.hidden.as_ref().map(|s| s.span),
                    filter: smdl_measure.filter.as_ref().map(|s| s.span),
                    window: smdl_measure.window.as_ref().map(|s| s.span),
                    grain_to_date: smdl_measure.grain_to_date.as_ref().map(|s| s.span),
                    time_dimension: smdl_measure.time_dimension.as_ref().map(|s| s.span),
                    non_additive: smdl_measure.non_additive.as_ref().map(|block| NonAdditiveSpans {
                        def: Some(block.def_span),
                        dimension: block.dimension.as_ref().map(|s| s.span),
                        window_choice: block.window_choice.as_ref().map(|s| s.span),
                        window_groupings: block.window_groupings.iter().map(|s| s.span).collect(),
                    }),
                },
            });
        }

        // A base may come later in the file, so bases are checked once every measure is converted.
        for measure in &measures {
            let MeasureKind::Cumulative(cumulative) = &measure.kind else {
                continue;
            };
            let error = |message: &str| measure_error(file_name, name, &measure.name, measure.spans.expr, message);
            let base = measures.iter().find(|candidate| candidate.name == cumulative.base);
            // Matched on the kind, not aggregation_type(), which a non-additive base also has.
            match base.map(|base| &base.kind) {
                Some(MeasureKind::Simple(AggregationType::Sum | AggregationType::Count)) => {}
                Some(MeasureKind::Simple(_)) => return Err(error("cumulative base measure must use sum or count")),
                Some(MeasureKind::NonAdditive(_)) => {
                    return Err(error("cumulative base measure cannot be non-additive"));
                }
                Some(MeasureKind::Derived | MeasureKind::Cumulative(_)) | None => {
                    return Err(error("expr must name a simple base measure in the same entity"));
                }
            }
        }

        // Validate no dimension/measure name collisions
        let dim_names: std::collections::HashSet<_> = dimensions.iter().map(|d| &d.name).collect();
        for measure in &measures {
            if dim_names.contains(&measure.name) {
                return Err(MetadataProviderError::InvalidEntityDefinition {
                    file: file_name.to_string(),
                    message: format!("Field '{}' is defined as both a dimension and a measure", measure.name),
                    span: smdl_entity
                        .measures
                        .get(&measure.name)
                        .map(|smdl_measure| smdl_measure.def_span),
                    diagnostic: None,
                });
            }
        }

        for primary_key_field in &primary_key {
            if !dim_names.contains(primary_key_field) {
                return Err(MetadataProviderError::InvalidEntityDefinition {
                    file: file_name.to_string(),
                    message: format!(
                        "Primary key field '{}' in entity '{}' must reference a dimension",
                        primary_key_field, name
                    ),
                    span: smdl_entity
                        .primary_key
                        .iter()
                        .find(|field| field.value == *primary_key_field)
                        .map(|field| field.span),
                    diagnostic: None,
                });
            }
        }

        // Convert relationships
        for (rel_name, smdl_rel) in &smdl_entity.relationships {
            let join_type = parse_join_type(&smdl_rel.join_type.value).map_err(|e| {
                MetadataProviderError::InvalidEntityDefinition {
                    file: file_name.to_string(),
                    message: format!("Invalid relationship '{}' join type: {}", rel_name, e),
                    span: Some(smdl_rel.join_type.span),
                    diagnostic: None,
                }
            })?;

            let to_entity = extract_target_entity(&smdl_rel.expr.value, name).map_err(|e| {
                MetadataProviderError::InvalidEntityDefinition {
                    file: file_name.to_string(),
                    message: format!("Invalid relationship '{}' join expression: {}", rel_name, e),
                    span: Some(smdl_rel.expr.span),
                    diagnostic: None,
                }
            })?;

            relationships.push(Relationship {
                name: rel_name.clone(),
                label: smdl_rel.label.as_ref().map(|s| s.value.clone()),
                from_entity: name.to_string(),
                to_entity,
                join_type,
                expr: smdl_rel.expr.value.clone(),
                spans: RelationshipSpans {
                    def: Some(smdl_rel.def_span),
                    label: smdl_rel.label.as_ref().map(|s| s.span),
                    join_type: Some(smdl_rel.join_type.span),
                    expr: Some(smdl_rel.expr.span),
                    description: smdl_rel.description.as_ref().map(|s| s.span),
                },
            });
        }

        // Desugar the flat SMDL fields into the canonical source. Table takes
        // precedence over query, mirroring the scan builder's historical
        // dispatch order for files that declare both. A CSL pair (mutually
        // exclusive with the other kinds, validated above) becomes an
        // unresolved `CslBlock` source; get_metadata resolves it later.
        let csl_pair = match (&smdl_entity.csl_package, &smdl_entity.csl_block) {
            (Some(csl_package), Some(csl_block)) => Some((csl_package.value.clone(), csl_block.value.clone())),
            _ => None,
        };
        let source = match (&smdl_entity.table_name, &smdl_entity.query, csl_pair) {
            (Some(table_name), _, _) => Some(EntitySource::Table {
                schema_name: smdl_entity.schema_name.as_ref().map(|s| s.value.clone()),
                table_name: table_name.value.clone(),
            }),
            (None, Some(sql), _) => Some(EntitySource::Query(sql.value.clone())),
            (None, None, Some((package, block))) => Some(EntitySource::CslBlock {
                package,
                block,
                resolution: None,
            }),
            (None, None, None) => None,
        };

        Ok(Entity {
            name: name.to_string(),
            label: smdl_entity.label.as_ref().map(|s| s.value.clone()),
            description: smdl_entity.description.as_ref().map(|s| s.value.clone()),
            synonyms: entity_synonyms,
            source,
            primary_key,
            time_dimension: smdl_entity.time_dimension.as_ref().map(|s| s.value.clone()),
            dimensions,
            measures,
            relationships,
            spans: EntitySpans {
                def: Some(smdl_entity.def_span),
                schema_name: smdl_entity.schema_name.as_ref().map(|s| s.span),
                table_name: smdl_entity.table_name.as_ref().map(|s| s.span),
                query: smdl_entity.query.as_ref().map(|s| s.span),
                csl_package: smdl_entity.csl_package.as_ref().map(|s| s.span),
                csl_block: smdl_entity.csl_block.as_ref().map(|s| s.span),
                label: smdl_entity.label.as_ref().map(|s| s.span),
                description: smdl_entity.description.as_ref().map(|s| s.span),
                synonyms: smdl_entity.synonyms.iter().map(|s| s.span).collect(),
                primary_key: smdl_entity.primary_key.iter().map(|s| s.span).collect(),
                time_dimension: smdl_entity.time_dimension.as_ref().map(|s| s.span),
            },
        })
    }

    pub(super) fn convert_smdl_domain(
        name: &str,
        smdl_domain: &SmdlDomain,
        file_name: &str,
        entities: &[Entity],
        domain_templates: &[DomainTemplateDefinition],
        unrestricted_model_reserved_name: &str,
    ) -> MetadataProviderResult<DomainDefinition> {
        if name == unrestricted_model_reserved_name {
            return Err(MetadataProviderError::InvalidDomainDefinition {
                file: file_name.to_string(),
                message: format!("domain name '{}' is reserved for the unrestricted semantic model", name),
                span: Some(smdl_domain.name.span),
                diagnostic: None,
            });
        }

        if !is_valid_domain_name(name) {
            return Err(MetadataProviderError::InvalidDomainDefinition {
                file: file_name.to_string(),
                message: format!(
                    "domain name '{}' is not a valid name: it becomes a schema in SQL and travels in a \
                     comma-separated grant header, so it must start with a letter or underscore and \
                     continue with letters, digits, or underscores",
                    name
                ),
                span: Some(smdl_domain.name.span),
                diagnostic: None,
            });
        }

        let spans = DomainSpans {
            def: Some(smdl_domain.def_span),
            label: smdl_domain.label.as_ref().map(|s| s.span),
            description: smdl_domain.description.as_ref().map(|s| s.span),
            template: smdl_domain.template.as_ref().map(|s| s.span),
            values: smdl_domain.values_span,
        };

        let source = if let Some(template_ref) = &smdl_domain.template {
            if !smdl_domain.entities.is_empty() || !smdl_domain.filters.is_empty() {
                return Err(MetadataProviderError::InvalidDomainDefinition {
                    file: file_name.to_string(),
                    message: format!(
                        "domain '{}' uses template '{}', so it cannot define entity or filter blocks",
                        name, template_ref.value
                    ),
                    span: smdl_domain
                        .entities
                        .values()
                        .next()
                        .map(|entity| entity.def_span)
                        .or_else(|| smdl_domain.filters.values().next().map(|filter| filter.def_span)),
                    diagnostic: None,
                });
            }

            let template = domain_templates
                .iter()
                .find(|template| template.name == template_ref.value)
                .ok_or_else(|| MetadataProviderError::InvalidDomainDefinition {
                    file: file_name.to_string(),
                    message: format!(
                        "domain '{}' references unknown domain_template '{}'",
                        name, template_ref.value
                    ),
                    span: Some(template_ref.span),
                    diagnostic: None,
                })?;

            let values = smdl_domain
                .values
                .values()
                .map(convert_smdl_domain_template_value)
                .collect::<Vec<_>>();
            validate_template_instance_values(name, template, &values, smdl_domain, file_name)?;

            DomainSource::TemplateInstance {
                template: template_ref.value.clone(),
                values,
            }
        } else {
            if smdl_domain.values_span.is_some() || !smdl_domain.values.is_empty() {
                return Err(MetadataProviderError::InvalidDomainDefinition {
                    file: file_name.to_string(),
                    message: format!("domain '{}' defines values but does not reference a template", name),
                    span: smdl_domain.values_span,
                    diagnostic: None,
                });
            }
            if smdl_domain.entities.is_empty() {
                return Err(MetadataProviderError::InvalidDomainDefinition {
                    file: file_name.to_string(),
                    message: format!("domain '{}' must list at least one entity", name),
                    span: Some(smdl_domain.def_span),
                    diagnostic: None,
                });
            }

            let owner = format!("domain '{}'", name);
            DomainSource::Inline {
                entities: smdl_domain
                    .entities
                    .values()
                    .map(|entity| convert_smdl_domain_entity_rule(&owner, entity, file_name, entities))
                    .collect::<MetadataProviderResult<Vec<_>>>()?,
                filters: smdl_domain
                    .filters
                    .values()
                    .map(|filter| convert_smdl_domain_filter(&owner, filter, file_name))
                    .collect::<MetadataProviderResult<Vec<_>>>()?,
            }
        };

        Ok(DomainDefinition {
            name: name.to_string(),
            label: smdl_domain.label.as_ref().map(|s| s.value.clone()),
            description: smdl_domain.description.as_ref().map(|s| s.value.clone()),
            source,
            spans,
        })
    }

    pub(super) fn convert_smdl_domain_template(
        name: &str,
        smdl_template: &SmdlDomainTemplate,
        file_name: &str,
        entities: &[Entity],
    ) -> MetadataProviderResult<DomainTemplateDefinition> {
        if smdl_template.entities.is_empty() {
            return Err(MetadataProviderError::InvalidDomainDefinition {
                file: file_name.to_string(),
                message: format!("domain_template '{}' must list at least one entity", name),
                span: Some(smdl_template.def_span),
                diagnostic: None,
            });
        }

        let owner = format!("domain_template '{}'", name);
        Ok(DomainTemplateDefinition {
            name: name.to_string(),
            parameters: smdl_template
                .parameters
                .values()
                .map(|parameter| convert_smdl_domain_template_parameter(&owner, parameter, file_name))
                .collect::<MetadataProviderResult<Vec<_>>>()?,
            entities: smdl_template
                .entities
                .values()
                .map(|entity| convert_smdl_domain_entity_rule(&owner, entity, file_name, entities))
                .collect::<MetadataProviderResult<Vec<_>>>()?,
            filters: smdl_template
                .filters
                .values()
                .map(|filter| convert_smdl_domain_filter(&owner, filter, file_name))
                .collect::<MetadataProviderResult<Vec<_>>>()?,
            spans: DomainTemplateSpans {
                def: Some(smdl_template.def_span),
            },
        })
    }

    /// Validate that all relationship references point to existing entities
    ///
    /// This method ensures referential integrity by verifying that every
    /// relationship's target entity is defined within the same metadata layer.
    /// This prevents runtime errors when building queries that reference
    /// non-existent entities.
    ///
    /// # Arguments
    /// * `entities` - All entities loaded from the metadata layer
    ///
    /// # Returns
    /// * `Ok(())` - All relationships are valid
    /// * `Err(MetadataProviderError)` - One or more relationships reference undefined entities
    pub(super) fn validate_relationships(entities: &[Entity]) -> MetadataProviderResult<()> {
        let entity_names: std::collections::HashSet<_> = entities.iter().map(|e| &e.name).collect();

        for entity in entities {
            for relationship in &entity.relationships {
                if !entity_names.contains(&relationship.to_entity) {
                    return Err(MetadataProviderError::UnknownEntityReference {
                        entity: relationship.to_entity.clone(),
                    });
                }
            }
        }

        Ok(())
    }
}

pub(super) fn convert_smdl_domain_template_parameter(
    owner: &str,
    parameter: &SmdlDomainTemplateParameter,
    file_name: &str,
) -> MetadataProviderResult<DomainTemplateParameter> {
    let value_type = parse_domain_template_value_type(&parameter.value_type.value).ok_or_else(|| {
        MetadataProviderError::InvalidDomainDefinition {
            file: file_name.to_string(),
            message: format!(
                "{} parameter '{}': unknown type '{}'",
                owner, parameter.name.value, parameter.value_type.value
            ),
            span: Some(parameter.value_type.span),
            diagnostic: None,
        }
    })?;

    Ok(DomainTemplateParameter {
        name: parameter.name.value.clone(),
        value_type,
        spans: DomainTemplateParameterSpans {
            def: Some(parameter.def_span),
            value_type: Some(parameter.value_type.span),
        },
    })
}

pub(super) fn convert_smdl_domain_entity_rule(
    owner: &str,
    rule: &SmdlDomainEntity,
    file_name: &str,
    entities: &[Entity],
) -> MetadataProviderResult<DomainEntityRule> {
    let entity = entities
        .iter()
        .find(|entity| entity.name == rule.entity.value)
        .ok_or_else(|| MetadataProviderError::InvalidDomainDefinition {
            file: file_name.to_string(),
            message: format!("{} references unknown entity '{}'", owner, rule.entity.value),
            span: Some(rule.entity.span),
            diagnostic: None,
        })?;

    let (fields, field_selection) = match &rule.field_selection {
        SmdlFieldSelection::All => (
            FieldSelection::All,
            FieldSelectionSpans {
                selection: None,
                fields: Vec::new(),
            },
        ),
        SmdlFieldSelection::Include { fields, span } => {
            validate_domain_fields(owner, entity, "include", fields, file_name)?;
            (
                FieldSelection::Include(fields.iter().map(|field| field.value.clone()).collect()),
                FieldSelectionSpans {
                    selection: Some(*span),
                    fields: fields.iter().map(|field| field.span).collect(),
                },
            )
        }
        SmdlFieldSelection::Exclude { fields, span } => {
            validate_domain_fields(owner, entity, "exclude", fields, file_name)?;
            (
                FieldSelection::Exclude(fields.iter().map(|field| field.value.clone()).collect()),
                FieldSelectionSpans {
                    selection: Some(*span),
                    fields: fields.iter().map(|field| field.span).collect(),
                },
            )
        }
    };

    Ok(DomainEntityRule {
        entity: rule.entity.value.clone(),
        fields,
        spans: DomainEntityRuleSpans {
            def: Some(rule.def_span),
            field_selection,
        },
    })
}

pub(super) fn validate_domain_fields(
    owner: &str,
    entity: &Entity,
    selection_kind: &str,
    fields: &[crate::metadata::Spanned<String>],
    file_name: &str,
) -> MetadataProviderResult<()> {
    for field in fields {
        if !entity_field_exists(entity, &field.value) {
            return Err(MetadataProviderError::InvalidDomainDefinition {
                file: file_name.to_string(),
                message: format!(
                    "{} entity '{}': {} references unknown field '{}'",
                    owner, entity.name, selection_kind, field.value
                ),
                span: Some(field.span),
                diagnostic: None,
            });
        }
    }

    Ok(())
}

pub(super) fn entity_field_exists(entity: &Entity, field_name: &str) -> bool {
    entity.dimensions.iter().any(|dimension| dimension.name == field_name)
        || entity.measures.iter().any(|measure| measure.name == field_name)
}

/// Whether a domain name can be both a SQL schema and one item of a grant header.
///
/// A domain name is two things at once: the schema a caller writes in `FROM <domain>.<entity>`, and one
/// element of the `X-Granted-Domains` list. Each imposes a shape, and the grant side is the one that bites:
/// the list is comma-separated with `*` meaning full access, so a domain named `*` would grant everything
/// and a domain named `a,b` would grant two other domains. Refusing the name at load is what keeps the
/// encoding unambiguous, and it costs nothing - neither name is queryable in SQL either.
pub(super) fn is_valid_domain_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub(super) fn convert_smdl_domain_filter(
    owner: &str,
    filter: &SmdlDomainFilter,
    file_name: &str,
) -> MetadataProviderResult<DomainFilterDefinition> {
    let mut unfiltered = Vec::with_capacity(filter.unfiltered.len());
    for entity in &filter.unfiltered {
        if unfiltered.contains(&entity.value) {
            return Err(MetadataProviderError::InvalidDomainDefinition {
                file: file_name.to_string(),
                message: format!(
                    "{} filter '{}': entity '{}' is listed twice in 'unfiltered'",
                    owner, filter.name.value, entity.value
                ),
                span: Some(entity.span),
                diagnostic: None,
            });
        }
        unfiltered.push(entity.value.clone());
    }

    Ok(DomainFilterDefinition {
        name: filter.name.value.clone(),
        expr: filter.expr.value.clone(),
        unfiltered,
        spans: DomainFilterSpans {
            def: Some(filter.def_span),
            expr: Some(filter.expr.span),
            unfiltered: filter.unfiltered.iter().map(|entity| entity.span).collect(),
        },
    })
}

pub(super) fn parse_domain_template_value_type(value_type: &str) -> Option<ParameterValueType> {
    ParameterValueType::parse(value_type)
}

pub(super) fn convert_smdl_domain_template_value(value: &SmdlDomainTemplateValue) -> DomainTemplateValue {
    DomainTemplateValue {
        parameter: value.parameter.value.clone(),
        value: match &value.value.value {
            SmdlDomainTemplateValueLiteral::Text(value) => DomainTemplateValueLiteral::Text(value.clone()),
            SmdlDomainTemplateValueLiteral::Number(value) => DomainTemplateValueLiteral::Number(value.clone()),
            SmdlDomainTemplateValueLiteral::Bool(value) => DomainTemplateValueLiteral::Bool(*value),
        },
        spans: DomainTemplateValueSpans {
            parameter: Some(value.parameter.span),
            value: Some(value.value.span),
        },
    }
}

pub(super) fn validate_template_instance_values(
    domain_name: &str,
    template: &DomainTemplateDefinition,
    values: &[DomainTemplateValue],
    smdl_domain: &SmdlDomain,
    file_name: &str,
) -> MetadataProviderResult<()> {
    let parameters_by_name: HashMap<&str, &DomainTemplateParameter> = template
        .parameters
        .iter()
        .map(|parameter| (parameter.name.as_str(), parameter))
        .collect();
    let values_by_name: HashMap<&str, &DomainTemplateValue> =
        values.iter().map(|value| (value.parameter.as_str(), value)).collect();

    for parameter in &template.parameters {
        if !values_by_name.contains_key(parameter.name.as_str()) {
            return Err(MetadataProviderError::InvalidDomainDefinition {
                file: file_name.to_string(),
                message: format!(
                    "domain '{}' uses template '{}' but does not supply required value '{}'",
                    domain_name, template.name, parameter.name
                ),
                span: smdl_domain
                    .values_span
                    .or_else(|| smdl_domain.template.as_ref().map(|s| s.span)),
                diagnostic: None,
            });
        }
    }

    for value in values {
        let Some(parameter) = parameters_by_name.get(value.parameter.as_str()) else {
            return Err(MetadataProviderError::InvalidDomainDefinition {
                file: file_name.to_string(),
                message: format!(
                    "domain '{}' supplies unknown value '{}' for template '{}'",
                    domain_name, value.parameter, template.name
                ),
                span: value.spans.parameter,
                diagnostic: None,
            });
        };

        if !template_value_matches_type(&value.value, parameter.value_type) {
            return Err(MetadataProviderError::InvalidDomainDefinition {
                file: file_name.to_string(),
                message: format!(
                    "domain '{}' value '{}' must match template parameter type '{}'",
                    domain_name,
                    value.parameter,
                    domain_template_value_type_name(parameter.value_type)
                ),
                span: value.spans.value,
                diagnostic: None,
            });
        }
    }

    Ok(())
}

pub(super) fn template_value_matches_type(value: &DomainTemplateValueLiteral, value_type: ParameterValueType) -> bool {
    matches!(
        (value_type, value),
        (ParameterValueType::Text, DomainTemplateValueLiteral::Text(_))
            | (ParameterValueType::Number, DomainTemplateValueLiteral::Number(_))
            | (ParameterValueType::Bool, DomainTemplateValueLiteral::Bool(_))
    )
}

pub(super) fn domain_template_value_type_name(value_type: ParameterValueType) -> &'static str {
    value_type.name()
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct NormalizedDomainInput {
    pub(super) name: String,
    pub(super) label: Option<String>,
    pub(super) description: Option<String>,
    pub(super) entities: Vec<DomainEntityRule>,
    pub(super) filters: Vec<DomainFilterDefinition>,
    pub(super) spans: DomainSpans,
}

pub(super) fn normalize_domains(
    domains: &[DomainDefinition],
    domain_templates: &[DomainTemplateDefinition],
    platform: &str,
    source_map: &SourceMap,
) -> MetadataProviderResult<Vec<NormalizedDomainInput>> {
    for template in domain_templates {
        validate_template_filter_placeholders(template, source_map)?;
    }

    domains
        .iter()
        .map(|domain| normalize_domain(domain, domain_templates, platform, source_map))
        .collect()
}

pub(super) fn normalize_domain(
    domain: &DomainDefinition,
    domain_templates: &[DomainTemplateDefinition],
    platform: &str,
    source_map: &SourceMap,
) -> MetadataProviderResult<NormalizedDomainInput> {
    let (entities, filters) = match &domain.source {
        DomainSource::Inline { entities, filters } => (entities.clone(), filters.clone()),
        DomainSource::TemplateInstance { template, values } => {
            let template_definition = domain_templates
                .iter()
                .find(|candidate| candidate.name == *template)
                .ok_or_else(|| {
                    invalid_domain_definition_for_span(
                        source_map,
                        domain.spans.template,
                        format!(
                            "domain '{}' references unknown domain_template '{}'",
                            domain.name, template
                        ),
                    )
                })?;

            let values_by_name: HashMap<&str, &DomainTemplateValue> =
                values.iter().map(|value| (value.parameter.as_str(), value)).collect();

            let filters = template_definition
                .filters
                .iter()
                .map(|filter| {
                    normalize_template_filter(
                        domain,
                        template_definition,
                        filter,
                        &values_by_name,
                        platform,
                        source_map,
                    )
                })
                .collect::<MetadataProviderResult<Vec<_>>>()?;

            (template_definition.entities.clone(), filters)
        }
    };

    Ok(NormalizedDomainInput {
        name: domain.name.clone(),
        label: domain.label.clone(),
        description: domain.description.clone(),
        entities,
        filters,
        spans: domain.spans.clone(),
    })
}

pub(super) fn validate_template_filter_placeholders(
    template: &DomainTemplateDefinition,
    source_map: &SourceMap,
) -> MetadataProviderResult<()> {
    let parameters_by_name: HashMap<&str, &DomainTemplateParameter> = template
        .parameters
        .iter()
        .map(|parameter| (parameter.name.as_str(), parameter))
        .collect();

    for filter in &template.filters {
        scan_template_placeholders(&filter.expr, filter.spans.expr, source_map, |placeholder| {
            if connection_reference_name(placeholder).is_some() {
                return Ok(());
            }

            if !is_template_placeholder_name(placeholder) {
                return Err(invalid_domain_definition_for_span(
                    source_map,
                    filter.spans.expr,
                    format!(
                        "domain_template '{}' filter '{}': invalid placeholder '${{{}}}'",
                        template.name, filter.name, placeholder
                    ),
                ));
            }

            if !parameters_by_name.contains_key(placeholder) {
                return Err(invalid_domain_definition_for_span(
                    source_map,
                    filter.spans.expr,
                    format!(
                        "domain_template '{}' filter '{}': unknown placeholder '{}'",
                        template.name, filter.name, placeholder
                    ),
                ));
            }

            Ok(())
        })?;
    }

    Ok(())
}

pub(super) fn normalize_template_filter(
    domain: &DomainDefinition,
    template: &DomainTemplateDefinition,
    filter: &DomainFilterDefinition,
    values_by_name: &HashMap<&str, &DomainTemplateValue>,
    platform: &str,
    source_map: &SourceMap,
) -> MetadataProviderResult<DomainFilterDefinition> {
    let platform = crate::sql::platform::platform_for(platform).map_err(|err| {
        invalid_domain_definition_for_span(
            source_map,
            filter.spans.expr,
            format!(
                "domain '{}' filter '{}' from template '{}': unsupported platform for SQL parsing: {}",
                domain.name, filter.name, template.name, err
            ),
        )
    })?;
    let dialect = platform.dialect();
    let expr = substitute_template_filter_expr(domain, template, filter, values_by_name, dialect, source_map)?;
    validate_template_filter_sql_after_substitution(domain, template, filter, &expr, dialect, source_map)?;

    Ok(DomainFilterDefinition {
        name: filter.name.clone(),
        expr,
        unfiltered: filter.unfiltered.clone(),
        spans: filter.spans.clone(),
    })
}

pub(super) fn substitute_template_filter_expr(
    domain: &DomainDefinition,
    template: &DomainTemplateDefinition,
    filter: &DomainFilterDefinition,
    values_by_name: &HashMap<&str, &DomainTemplateValue>,
    dialect: &dyn PlatformDialect,
    source_map: &SourceMap,
) -> MetadataProviderResult<String> {
    let mut result = String::new();
    let mut substituted = String::new();
    let mut search_start = 0;

    while let Some(start_relative) = filter.expr[search_start..].find("${") {
        let start = search_start + start_relative;
        let placeholder_start = start + 2;
        let Some(end_relative) = filter.expr[placeholder_start..].find('}') else {
            return Err(invalid_domain_definition_for_span(
                source_map,
                filter.spans.expr,
                format!(
                    "domain_template '{}' filter '{}': unresolved template placeholder remains after substitution",
                    template.name, filter.name
                ),
            ));
        };
        let end = placeholder_start + end_relative;
        let placeholder = &filter.expr[placeholder_start..end];

        if connection_reference_name(placeholder).is_some() {
            result.push_str(&filter.expr[search_start..=end]);
            substituted.push_str(&filter.expr[search_start..start]);
            search_start = end + 1;
            continue;
        }

        let value = values_by_name.get(placeholder).ok_or_else(|| {
            invalid_domain_definition_for_span(
                source_map,
                domain.spans.values.or(domain.spans.template).or(filter.spans.expr),
                format!(
                    "domain '{}' uses template '{}' but does not supply required value '{}' referenced by filter '{}'",
                    domain.name, template.name, placeholder, filter.name
                ),
            )
        })?;

        let literal = render_template_value_as_sql_literal(&value.value, dialect);
        result.push_str(&filter.expr[search_start..start]);
        result.push_str(&literal);
        substituted.push_str(&filter.expr[search_start..start]);
        substituted.push_str(&literal);
        search_start = end + 1;
    }

    result.push_str(&filter.expr[search_start..]);
    substituted.push_str(&filter.expr[search_start..]);

    if contains_unquoted_placeholder_start(&substituted) {
        return Err(invalid_domain_definition_for_span(
            source_map,
            filter.spans.expr,
            format!(
                "domain_template '{}' filter '{}': unresolved template placeholder remains after substitution",
                template.name, filter.name
            ),
        ));
    }

    Ok(result)
}

pub(super) fn render_template_value_as_sql_literal(
    value: &DomainTemplateValueLiteral,
    dialect: &dyn PlatformDialect,
) -> String {
    match value {
        DomainTemplateValueLiteral::Text(value) => dialect.quote_string_literal(value),
        DomainTemplateValueLiteral::Number(value) => value.clone(),
        DomainTemplateValueLiteral::Bool(true) => "TRUE".to_string(),
        DomainTemplateValueLiteral::Bool(false) => "FALSE".to_string(),
    }
}

pub(super) fn validate_template_filter_sql_after_substitution(
    domain: &DomainDefinition,
    template: &DomainTemplateDefinition,
    filter: &DomainFilterDefinition,
    expr: &str,
    dialect: &dyn PlatformDialect,
    source_map: &SourceMap,
) -> MetadataProviderResult<()> {
    let sql = format!("SELECT {} FROM dummy", with_neutral_connection_references(expr));

    let statements = crate::sqlparser::parser::Parser::parse_sql(dialect, &sql).map_err(|err| {
        invalid_domain_definition_for_span(
            source_map,
            filter.spans.expr,
            format!(
                "domain '{}' filter '{}' from template '{}': invalid SQL after template substitution: {}",
                domain.name, filter.name, template.name, err
            ),
        )
    })?;

    let is_single_unnamed_expr = match statements.as_slice() {
        [crate::sqlparser::ast::Statement::Query(query)] => match query.body.as_ref() {
            crate::sqlparser::ast::SetExpr::Select(select) => {
                matches!(
                    select.projection.as_slice(),
                    [crate::sqlparser::ast::SelectItem::UnnamedExpr(_)]
                )
            }
            _ => false,
        },
        _ => false,
    };

    if !is_single_unnamed_expr {
        return Err(invalid_domain_definition_for_span(
            source_map,
            filter.spans.expr,
            format!(
                "domain '{}' filter '{}' from template '{}': invalid SQL after template substitution: expected a single scalar expression",
                domain.name, filter.name, template.name
            ),
        ));
    }

    Ok(())
}

pub(super) fn scan_template_placeholders<F>(
    expr: &str,
    expr_span: Option<crate::metadata::Span>,
    source_map: &SourceMap,
    mut visit: F,
) -> MetadataProviderResult<()>
where
    F: FnMut(&str) -> MetadataProviderResult<()>,
{
    let mut search_start = 0;

    while let Some(start_relative) = expr[search_start..].find("${") {
        let placeholder_start = search_start + start_relative + 2;
        let Some(end_relative) = expr[placeholder_start..].find('}') else {
            return Err(invalid_domain_definition_for_span(
                source_map,
                expr_span,
                "domain_template filter contains an unterminated placeholder".to_string(),
            ));
        };
        let end = placeholder_start + end_relative;
        visit(&expr[placeholder_start..end])?;
        search_start = end + 1;
    }

    Ok(())
}

pub(super) fn is_template_placeholder_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic()) && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

pub(super) fn contains_unquoted_placeholder_start(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut index = 0;
    let mut in_single_quote = false;

    while index < bytes.len() {
        match bytes[index] {
            b'\'' => {
                if in_single_quote && bytes.get(index + 1) == Some(&b'\'') {
                    index += 2;
                } else {
                    in_single_quote = !in_single_quote;
                    index += 1;
                }
            }
            b'$' if !in_single_quote && bytes.get(index + 1) == Some(&b'{') => return true,
            _ => index += 1,
        }
    }

    false
}

pub(super) fn convert_smdl_connection_parameter(
    parameter: &SmdlConnectionParameter,
    source_map: &SourceMap,
    declared: &[ConnectionParameterDefinition],
) -> MetadataProviderResult<ConnectionParameterDefinition> {
    let name = &parameter.name.value;
    let invalid = |span: crate::metadata::Span, message: String| MetadataProviderError::InvalidConnectionParameter {
        file: file_name_for_span(source_map, Some(span)),
        message,
        span: Some(span),
        diagnostic: None,
    };

    if let Some(invalid_char) = name
        .chars()
        .find(|ch| !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || *ch == '_'))
    {
        return Err(invalid(
            parameter.name.span,
            format!(
                "connection_parameter '{}': '{}' is not allowed in a name; use lowercase letters, digits and '_'",
                name, invalid_char
            ),
        ));
    }

    if !is_connection_parameter_name(name) {
        return Err(invalid(
            parameter.name.span,
            format!(
                "connection_parameter '{}': a name must start with a lowercase letter",
                name
            ),
        ));
    }

    if let Some(existing) = declared.iter().find(|existing| existing.name == *name) {
        let first_file = file_name_for_span(source_map, existing.spans.name);
        return Err(invalid(
            parameter.name.span,
            format!(
                "connection_parameter '{}' is declared more than once; the first declaration is in '{}'. \
                 A layer declares each connection parameter once.",
                name, first_file
            ),
        ));
    }

    let Some(value_type) = &parameter.value_type else {
        return Err(invalid(
            parameter.def_span,
            format!(
                "connection_parameter '{}' declares no 'type'; use one of {}",
                name,
                ParameterValueType::allowed_names()
            ),
        ));
    };

    let parsed_type = ParameterValueType::parse(&value_type.value).ok_or_else(|| {
        invalid(
            value_type.span,
            format!(
                "connection_parameter '{}': unknown type '{}'; use one of {}",
                name,
                value_type.value,
                ParameterValueType::allowed_names()
            ),
        )
    })?;

    Ok(ConnectionParameterDefinition {
        name: name.clone(),
        value_type: parsed_type,
        spans: ConnectionParameterSpans {
            def: Some(parameter.def_span),
            name: Some(parameter.name.span),
            value_type: Some(value_type.span),
        },
    })
}

pub fn connection_parameter_warnings(metadata: &Metadata) -> Vec<String> {
    let inline_filters = metadata.domains.iter().flat_map(|domain| match &domain.source {
        DomainSource::Inline { filters, .. } => filters.as_slice(),
        DomainSource::TemplateInstance { .. } => &[],
    });
    let template_filters = metadata
        .domain_templates
        .iter()
        .flat_map(|template| template.filters.iter());
    let read: HashSet<String> = inline_filters
        .chain(template_filters)
        .flat_map(|filter| connection_references(&filter.expr))
        .collect();

    metadata
        .connection_parameters
        .iter()
        .filter(|parameter| !read.contains(&parameter.name))
        .map(|parameter| {
            format!(
                "connection parameter '{}' is declared, but no domain filter reads it",
                parameter.name
            )
        })
        .collect()
}

/// Convert an authored tenancy policy and check it against the entities it will
/// govern.
///
/// The checks exist so a mistake stops the model at load time rather than
/// surfacing later as rows the author did not expect. Every message names the
/// entity and field involved, and says what to do about it.
pub(super) fn convert_tenancy(
    smdl_tenancy: &crate::metadata::smdl::SmdlTenancy,
    entities: &[Entity],
    source_map: &SourceMap,
) -> MetadataProviderResult<TenancyDefinition> {
    let Some(row_filter) = &smdl_tenancy.row_filter else {
        return Err(invalid_tenancy_policy_for_span(
            source_map,
            smdl_tenancy.def_span.into(),
            "tenancy policy declares no isolation: add a 'row_filter' block naming the field that marks tenant ownership.".to_string(),
        ));
    };

    let Some(default_field) = &row_filter.field else {
        return Err(invalid_tenancy_policy_for_span(
            source_map,
            row_filter.def_span.into(),
            "tenancy row_filter declares no 'field': name the dimension that marks tenant ownership.".to_string(),
        ));
    };

    let known = |name: &str| entities.iter().any(|e| e.name == name);
    // A tenant key is an identifier. The other declarable types parse but are
    // meaningless as one, and catching that here beats a coercion failure at
    // query time.
    let check_key_type = |entity: &str, field: &str, span: Option<crate::metadata::Span>| {
        let declared = entities
            .iter()
            .find(|e| e.name == entity)
            .and_then(|e| e.dimensions.iter().find(|d| d.name == field))
            .map(|d| d.data_type);
        match declared {
            Some(DataType::Text) | Some(DataType::Integer) | None => Ok(()),
            Some(other) => Err(invalid_tenancy_policy_for_span(
                source_map,
                span,
                format!(
                    "tenancy field '{}' on entity '{}' is declared '{}'. A tenant key is an identifier, so it must be 'text' or 'integer'.",
                    field,
                    entity,
                    data_type_keyword(other)
                ),
            )),
        }
    };
    let has_dimension = |entity: &str, field: &str| {
        entities
            .iter()
            .find(|e| e.name == entity)
            .is_some_and(|e| e.dimensions.iter().any(|d| d.name == field))
    };

    for shared in &row_filter.shared_entities {
        if !known(&shared.value) {
            return Err(invalid_tenancy_policy_for_span(
                source_map,
                Some(shared.span),
                format!("tenancy shared_entities names unknown entity '{}'.", shared.value),
            ));
        }
    }

    let mut overrides = Vec::new();
    for (name, override_block) in &row_filter.entities {
        if !known(name) {
            return Err(invalid_tenancy_policy_for_span(
                source_map,
                Some(override_block.entity.span),
                format!("tenancy entity override names unknown entity '{}'.", name),
            ));
        }
        if row_filter.shared_entities.iter().any(|e| &e.value == name) {
            return Err(invalid_tenancy_policy_for_span(
                source_map,
                Some(override_block.entity.span),
                format!(
                    "entity '{}' is declared shared and also given a tenant field override. It is either exempt from tenant filtering or filtered on a field, not both.",
                    name
                ),
            ));
        }
        let Some(field) = &override_block.field else {
            return Err(invalid_tenancy_policy_for_span(
                source_map,
                Some(override_block.def_span),
                format!(
                    "tenancy entity override for '{}' declares no 'field': name the dimension that marks tenant ownership on this entity.",
                    name
                ),
            ));
        };
        if !has_dimension(name, &field.value) {
            return Err(invalid_tenancy_policy_for_span(
                source_map,
                Some(field.span),
                format!(
                    "tenancy entity override for '{}' names field '{}', which is not a dimension on that entity. Declare it as a dimension, or name the column that is.",
                    name, field.value
                ),
            ));
        }
        check_key_type(name, &field.value, Some(field.span))?;
        overrides.push(TenantEntityOverride {
            entity: name.clone(),
            field: field.value.clone(),
            spans: TenantEntityOverrideSpans {
                def: Some(override_block.def_span),
                entity: Some(override_block.entity.span),
                field: Some(field.span),
            },
        });
    }

    // The gate: every entity is either filtered on a declared dimension or
    // explicitly exempt. Silence here would mean an where_determined tenant-owned
    // table that looks safe.
    for entity in entities {
        if row_filter.shared_entities.iter().any(|e| e.value == entity.name) {
            continue;
        }
        if overrides.iter().any(|o| o.entity == entity.name) {
            continue;
        }
        check_key_type(&entity.name, &default_field.value, Some(default_field.span))?;
        if !has_dimension(&entity.name, &default_field.value) {
            return Err(invalid_tenancy_policy_for_span(
                source_map,
                Some(default_field.span),
                format!(
                    "entity '{}' has no dimension '{}', so tenancy cannot filter it. Declare that dimension on '{}', give the entity its own field with a tenancy entity override, or add it to shared_entities if it holds reference data common to every tenant.",
                    entity.name, default_field.value, entity.name
                ),
            ));
        }
    }

    Ok(TenancyDefinition {
        row_filter: TenantRowFilterDefinition {
            default_field: default_field.value.clone(),
            shared_entities: row_filter.shared_entities.iter().map(|e| e.value.clone()).collect(),
            entity_overrides: overrides,
            spans: TenantRowFilterSpans {
                def: Some(row_filter.def_span),
                field: Some(default_field.span),
                shared_entities: None,
            },
        },
        spans: TenancySpans {
            def: Some(smdl_tenancy.def_span),
        },
    })
}

/// The SMDL keyword for a data type, so diagnostics speak the language the
/// author wrote rather than the Rust variant name.
pub(super) fn data_type_keyword(data_type: DataType) -> &'static str {
    match data_type {
        DataType::Text => "text",
        DataType::Integer => "integer",
        DataType::Float => "float",
        DataType::Number => "number",
        DataType::Decimal => "decimal",
        DataType::Date => "date",
        DataType::Datetime => "datetime",
        DataType::Boolean => "bool",
    }
}

pub(super) fn invalid_tenancy_policy_for_span(
    source_map: &SourceMap,
    span: Option<crate::metadata::Span>,
    message: String,
) -> MetadataProviderError {
    MetadataProviderError::InvalidTenancyPolicy {
        file: file_name_for_span(source_map, span),
        message,
        span,
        diagnostic: None,
    }
}

pub(super) fn invalid_domain_definition_for_span(
    source_map: &SourceMap,
    span: Option<crate::metadata::Span>,
    message: String,
) -> MetadataProviderError {
    MetadataProviderError::InvalidDomainDefinition {
        file: file_name_for_span(source_map, span),
        message,
        span,
        diagnostic: None,
    }
}

pub(super) fn file_name_for_span(source_map: &SourceMap, span: Option<crate::metadata::Span>) -> String {
    span.and_then(|span| source_map.lookup(span.start).map(|location| location.file.to_string()))
        .unwrap_or_else(|| "<unknown>".to_string())
}

/// Resolves how a measure is computed: cumulative with window or grain_to_date,
/// non-additive with a non_additive block, else simple with aggregation_type,
/// else derived. The caller checks the cumulative base once every measure is
/// converted.
fn resolve_measure_kind(
    entity: &str,
    measure: &str,
    smdl_measure: &SmdlMeasure,
    aggregation_type: Option<AggregationType>,
    entity_time_dimension: Option<&crate::metadata::Spanned<String>>,
    dimensions: &[Dimension],
    file_name: &str,
) -> MetadataProviderResult<MeasureKind> {
    let error = |span, message: &str| measure_error(file_name, entity, measure, Some(span), message);
    if let Some(block) = &smdl_measure.non_additive {
        if smdl_measure.window.is_some() || smdl_measure.grain_to_date.is_some() {
            return Err(error(
                block.def_span,
                "non_additive cannot be combined with window or grain_to_date",
            ));
        }
    }
    let frame = match (&smdl_measure.window, &smdl_measure.grain_to_date) {
        (None, None) => {
            if let Some(time) = &smdl_measure.time_dimension {
                return Err(error(time.span, "time_dimension requires window or grain_to_date"));
            }
            let Some(block) = &smdl_measure.non_additive else {
                return Ok(aggregation_type.map_or(MeasureKind::Derived, MeasureKind::Simple));
            };
            // Without aggregation_type the measure is derived, even when expr holds an aggregate.
            let Some(aggregation) = aggregation_type else {
                return Err(error(
                    block.def_span,
                    "non_additive needs aggregation_type; for an aggregate written in expr, \
                     such as SUM(balance), set aggregation_type = \"custom\"",
                ));
            };
            return resolve_non_additive(block, aggregation, entity_time_dimension, dimensions)
                .map(MeasureKind::NonAdditive)
                .map_err(|(span, message)| error(span, &message));
        }
        (Some(window), None) => parse_cumulative_window(&window.value).map_err(|reason| error(window.span, &reason))?,
        (None, Some(grain)) => {
            CumulativeFrame::ToDate(grain.value.parse().map_err(|reason| error(grain.span, reason))?)
        }
        (Some(window), Some(_)) => return Err(error(window.span, "window and grain_to_date are mutually exclusive")),
    };
    if aggregation_type.is_some() || smdl_measure.filter.is_some() {
        return Err(error(
            smdl_measure.def_span,
            "cumulative measures cannot declare aggregation_type or filter",
        ));
    }
    let Some(time) = smdl_measure.time_dimension.as_ref().or(entity_time_dimension) else {
        return Err(error(
            smdl_measure.def_span,
            "add time_dimension to this measure or its entity",
        ));
    };
    let Some(dimension) = dimensions.iter().find(|dimension| dimension.name == time.value) else {
        return Err(error(
            time.span,
            &format!("time_dimension '{}' is not a dimension", time.value),
        ));
    };
    if !matches!(dimension.data_type, DataType::Date | DataType::Datetime) {
        return Err(error(
            time.span,
            &format!("time_dimension '{}' must have type date or datetime", time.value),
        ));
    }
    Ok(MeasureKind::Cumulative(CumulativeMeasure {
        base: smdl_measure.expr.value.trim().to_string(),
        frame,
        time_dimension: time.value.clone(),
    }))
}

/// An entity error on one measure: `measure 'entity.measure': {message}`.
fn measure_error(
    file_name: &str,
    entity: &str,
    measure: &str,
    span: Option<crate::metadata::Span>,
    message: &str,
) -> MetadataProviderError {
    MetadataProviderError::InvalidEntityDefinition {
        file: file_name.to_string(),
        message: format!("measure '{entity}.{measure}': {message}"),
        span,
        diagnostic: None,
    }
}

pub(crate) fn parse_cumulative_window(value: &str) -> Result<CumulativeFrame, String> {
    let words: Vec<_> = value.split_whitespace().collect();
    if words.len() != 2 {
        return Err("window must be a positive duration such as '7 days'".into());
    }
    let count = words[0]
        .parse::<u32>()
        .map_err(|_| "window duration must be a positive integer")?;
    if count == 0 {
        return Err("window duration must be greater than zero".into());
    }
    let unit = words[1].parse::<CumulativeUnit>()?;
    if unit.months_days(count).is_none() {
        return Err("window duration is too large".into());
    }
    Ok(CumulativeFrame::Rolling { count, unit })
}

pub(super) fn validate_synonyms(
    synonyms: &[crate::metadata::Spanned<String>],
    object_label: &str,
    file_name: &str,
) -> MetadataProviderResult<()> {
    let mut seen: Vec<&crate::metadata::Spanned<String>> = Vec::new();

    for synonym in synonyms {
        if synonym.value.trim().is_empty() {
            return Err(MetadataProviderError::InvalidEntityDefinition {
                file: file_name.to_string(),
                message: format!("{object_label}: synonym must not be empty"),
                span: Some(synonym.span),
                diagnostic: None,
            });
        }

        if let Some(previous) = seen
            .iter()
            .find(|seen_synonym| seen_synonym.value.eq_ignore_ascii_case(&synonym.value))
        {
            return Err(MetadataProviderError::InvalidEntityDefinition {
                file: file_name.to_string(),
                message: format!(
                    "{object_label}: duplicate synonym '{}' conflicts with '{}' (case-insensitive)",
                    synonym.value, previous.value
                ),
                span: Some(synonym.span),
                diagnostic: None,
            });
        }

        seen.push(synonym);
    }

    Ok(())
}

pub(super) fn annotate_error(mut err: MetadataProviderError, source_map: &SourceMap) -> MetadataProviderError {
    let message = err.to_string();
    match &mut err {
        MetadataProviderError::SmdlParseError { span, diagnostic, .. }
        | MetadataProviderError::InvalidEntityDefinition { span, diagnostic, .. }
        | MetadataProviderError::InvalidTenancyPolicy { span, diagnostic, .. }
        | MetadataProviderError::InvalidDomainDefinition { span, diagnostic, .. }
        | MetadataProviderError::InvalidConnectionParameter { span, diagnostic, .. } => {
            if diagnostic.is_none() {
                *diagnostic = span.and_then(|span| SourceDiagnostic::at(source_map, span, &message));
            }
        }
        _ => {}
    }
    err
}
