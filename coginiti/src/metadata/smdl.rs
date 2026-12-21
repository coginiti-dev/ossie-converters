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

use crate::metadata::{FileSpanBuilder, SourceMap, Span, Spanned};
use hcl::edit::expr::Expression as EditExpression;
use hcl::edit::expr::ObjectKey;
use hcl::edit::expr::UnaryOperator;
use hcl::edit::structure::{Block, Body, Structure};
use hcl::edit::template::{Element as TemplateElement, Template as EditTemplate};
use hcl::edit::Span as HclSpan;
use hcl::eval::{Context as HclEvalContext, Evaluate};
use indexmap::IndexMap;
use std::error::Error;
use std::fmt;
use std::ops::Range;

/// Root structure for parsing .smdl files using HCL format.
#[derive(Debug, Clone)]
pub struct SmdlFile {
    /// Entities defined in this file.
    pub entities: IndexMap<String, SmdlEntity>,
    /// Domains defined in this file.
    pub domains: IndexMap<String, SmdlDomain>,
    /// Domain templates defined in this file.
    pub domain_templates: IndexMap<String, SmdlDomainTemplate>,
    /// Tenancy blocks found in this file, in source order.
    ///
    /// A layer declares its tenancy once, but that is a *layer* rule and a file
    /// is only part of a layer — so the parser records what was written and the
    /// provider, which sees every file, enforces it.
    pub tenancy: Vec<SmdlTenancy>,
    pub connection_parameters: IndexMap<String, SmdlConnectionParameter>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SmdlConnectionParameter {
    pub name: Spanned<String>,
    pub value_type: Option<Spanned<String>>,
    pub def_span: Span,
}

/// Authored tenancy policy. Declaring the block makes tenancy required — there
/// is deliberately no `required` attribute to switch it off.
#[derive(Debug, Clone)]
pub struct SmdlTenancy {
    pub row_filter: Option<SmdlTenantRowFilter>,
    pub def_span: Span,
}

/// Row-filter isolation: which field marks tenant ownership, which entities are
/// exempt, and which name the field differently.
#[derive(Debug, Clone)]
pub struct SmdlTenantRowFilter {
    pub field: Option<Spanned<String>>,
    pub shared_entities: Vec<Spanned<String>>,
    pub entities: IndexMap<String, SmdlTenantEntityOverride>,
    pub def_span: Span,
}

/// An entity whose ownership column differs from the policy default.
#[derive(Debug, Clone)]
pub struct SmdlTenantEntityOverride {
    pub entity: Spanned<String>,
    pub field: Option<Spanned<String>>,
    pub def_span: Span,
}

/// Entity definition in SMDL format
#[derive(Debug, Clone)]
pub struct SmdlEntity {
    pub schema_name: Option<Spanned<String>>,
    pub table_name: Option<Spanned<String>>,
    pub query: Option<Spanned<String>>,
    pub csl_package: Option<Spanned<String>>,
    pub csl_block: Option<Spanned<String>>,
    pub label: Option<Spanned<String>>,
    pub description: Option<Spanned<String>>,
    pub synonyms: Vec<Spanned<String>>,
    pub primary_key: Vec<Spanned<String>>,
    pub time_dimension: Option<Spanned<String>>,
    pub dimensions: IndexMap<String, SmdlDimension>,
    pub measures: IndexMap<String, SmdlMeasure>,
    pub relationships: IndexMap<String, SmdlRelationship>,
    pub def_span: Span,
}

/// Dimension definition in SMDL format
#[derive(Debug, Clone)]
pub struct SmdlDimension {
    pub label: Option<Spanned<String>>,
    pub data_type: Spanned<String>,
    pub expr: Spanned<String>,
    pub description: Option<Spanned<String>>,
    pub synonyms: Vec<Spanned<String>>,
    pub hidden: Option<Spanned<bool>>,
    pub def_span: Span,
}

/// Measure definition in SMDL format
#[derive(Debug, Clone)]
pub struct SmdlMeasure {
    pub label: Option<Spanned<String>>,
    pub data_type: Spanned<String>,
    pub expr: Spanned<String>,
    pub aggregation_type: Option<Spanned<String>>,
    pub description: Option<Spanned<String>>,
    pub synonyms: Vec<Spanned<String>>,
    pub hidden: Option<Spanned<bool>>,
    pub filter: Option<Spanned<String>>,
    pub window: Option<Spanned<String>>,
    pub grain_to_date: Option<Spanned<String>>,
    pub time_dimension: Option<Spanned<String>>,
    pub non_additive: Option<SmdlNonAdditive>,
    pub def_span: Span,
}

/// A measure's `non_additive` block as written. The provider resolves the
/// missing `dimension` and checks every value.
#[derive(Debug, Clone)]
pub struct SmdlNonAdditive {
    pub dimension: Option<Spanned<String>>,
    pub window_choice: Option<Spanned<String>>,
    pub window_groupings: Vec<Spanned<String>>,
    pub def_span: Span,
}

/// Relationship definition in SMDL format
#[derive(Debug, Clone)]
pub struct SmdlRelationship {
    pub label: Option<Spanned<String>>,
    pub join_type: Spanned<String>,
    pub expr: Spanned<String>,
    pub description: Option<Spanned<String>>,
    pub def_span: Span,
}

/// Domain definition in SMDL format.
#[derive(Debug, Clone, PartialEq)]
pub struct SmdlDomain {
    pub name: Spanned<String>,
    pub label: Option<Spanned<String>>,
    pub description: Option<Spanned<String>>,
    pub template: Option<Spanned<String>>,
    pub values: IndexMap<String, SmdlDomainTemplateValue>,
    pub values_span: Option<Span>,
    pub entities: IndexMap<String, SmdlDomainEntity>,
    pub filters: IndexMap<String, SmdlDomainFilter>,
    pub def_span: Span,
}

/// Domain template definition in SMDL format.
#[derive(Debug, Clone, PartialEq)]
pub struct SmdlDomainTemplate {
    pub name: Spanned<String>,
    pub parameters: IndexMap<String, SmdlDomainTemplateParameter>,
    pub entities: IndexMap<String, SmdlDomainEntity>,
    pub filters: IndexMap<String, SmdlDomainFilter>,
    pub def_span: Span,
}

/// Entity visibility rule inside a domain or domain template.
#[derive(Debug, Clone, PartialEq)]
pub struct SmdlDomainEntity {
    pub entity: Spanned<String>,
    pub field_selection: SmdlFieldSelection,
    pub def_span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SmdlFieldSelection {
    All,
    Include { fields: Vec<Spanned<String>>, span: Span },
    Exclude { fields: Vec<Spanned<String>>, span: Span },
}

/// Domain filter definition in SMDL format.
#[derive(Debug, Clone, PartialEq)]
pub struct SmdlDomainFilter {
    pub name: Spanned<String>,
    pub expr: Spanned<String>,
    pub unfiltered: Vec<Spanned<String>>,
    pub def_span: Span,
}

/// Domain template parameter definition in SMDL format.
#[derive(Debug, Clone, PartialEq)]
pub struct SmdlDomainTemplateParameter {
    pub name: Spanned<String>,
    pub value_type: Spanned<String>,
    pub def_span: Span,
}

/// Template instance value inside a templated domain.
#[derive(Debug, Clone, PartialEq)]
pub struct SmdlDomainTemplateValue {
    pub parameter: Spanned<String>,
    pub value: Spanned<SmdlDomainTemplateValueLiteral>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SmdlDomainTemplateValueLiteral {
    Text(String),
    Number(String),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmdlSyntaxError {
    pub message: String,
    pub span: Option<Span>,
}

impl fmt::Display for SmdlSyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for SmdlSyntaxError {}

#[derive(Default)]
struct EntityAttrs {
    schema_name: Option<Spanned<String>>,
    table_name: Option<Spanned<String>>,
    query: Option<Spanned<String>>,
    csl_package: Option<Spanned<String>>,
    csl_block: Option<Spanned<String>>,
    label: Option<Spanned<String>>,
    description: Option<Spanned<String>>,
    synonyms: Vec<Spanned<String>>,
    primary_key: Vec<Spanned<String>>,
    time_dimension: Option<Spanned<String>>,
}

#[derive(Default)]
struct FieldAttrs {
    label: Option<Spanned<String>>,
    data_type: Option<Spanned<String>>,
    expr: Option<Spanned<String>>,
    aggregation_type: Option<Spanned<String>>,
    description: Option<Spanned<String>>,
    synonyms: Vec<Spanned<String>>,
    hidden: Option<Spanned<bool>>,
    filter: Option<Spanned<String>>,
    window: Option<Spanned<String>>,
    grain_to_date: Option<Spanned<String>>,
    time_dimension: Option<Spanned<String>>,
    join_type: Option<Spanned<String>>,
}

#[derive(Default)]
struct DomainAttrs {
    label: Option<Spanned<String>>,
    description: Option<Spanned<String>>,
    template: Option<Spanned<String>>,
    values: IndexMap<String, SmdlDomainTemplateValue>,
    values_span: Option<Span>,
}

#[derive(Default)]
struct DomainFilterAttrs {
    expr: Option<Spanned<String>>,
    unfiltered: Vec<Spanned<String>>,
}

#[derive(Default)]
struct DomainTemplateParameterAttrs {
    value_type: Option<Spanned<String>>,
}

impl SmdlFile {
    pub fn parse(content: &str, spans: &FileSpanBuilder) -> Result<Self, SmdlSyntaxError> {
        let body = hcl::edit::parser::parse_body(content).map_err(|e| {
            syntax_error(
                e.message().to_string(),
                span_for_parse_error_offset(content, e.location().offset(), spans),
            )
        })?;
        parse_file_body(&body, spans, content)
    }

    /// Parse content that is not part of a tracked layer, with throwaway
    /// spans. Only tests call it today; it stays public because the converter
    /// is meant to be usable outside this crate.
    pub fn parse_standalone(content: &str) -> Result<Self, SmdlSyntaxError> {
        let mut map = SourceMap::default();
        let spans = map.add_file("standalone.smdl".to_string(), content.to_string());
        Self::parse(content, &spans)
    }
}

fn parse_file_body(body: &Body, spans: &FileSpanBuilder, source: &str) -> Result<SmdlFile, SmdlSyntaxError> {
    let mut entities = IndexMap::new();
    let mut domains = IndexMap::new();
    let mut domain_templates = IndexMap::new();
    let mut tenancy: Vec<SmdlTenancy> = Vec::new();
    let mut connection_parameters = IndexMap::new();

    for structure in body.iter() {
        match structure {
            Structure::Block(block) if block.ident.as_str() == "entity" => {
                let (name, name_span) = single_string_label(block, spans, "entity")?;
                if entities.contains_key(&name) {
                    // Duplicate labels are wrong values present in source, so keep
                    // the second label token as the diagnostic span.
                    return Err(syntax_error(format!("Duplicate entity '{}'", name), Some(name_span)));
                }
                let entity = parse_entity_block(&name, block, spans)?;
                entities.insert(name, entity);
            }
            Structure::Block(block) if block.ident.as_str() == "domain" => {
                let (name, name_span) = single_string_label(block, spans, "domain")?;
                if domains.contains_key(&name) {
                    return Err(syntax_error(format!("Duplicate domain '{}'", name), Some(name_span)));
                }
                domains.insert(name.clone(), parse_domain_block(block, spans, source)?);
            }
            Structure::Block(block) if block.ident.as_str() == "domain_template" => {
                let (name, name_span) = single_string_label(block, spans, "domain_template")?;
                if domain_templates.contains_key(&name) {
                    return Err(syntax_error(
                        format!("Duplicate domain_template '{}'", name),
                        Some(name_span),
                    ));
                }
                domain_templates.insert(name.clone(), parse_domain_template_block(block, spans, source)?);
            }
            Structure::Block(block) if block.ident.as_str() == "tenancy" => {
                tenancy.push(parse_tenancy_block(block, spans)?);
            }
            Structure::Block(block) if block.ident.as_str() == CONNECTION_PARAMETER_BLOCK => {
                let (name, name_span) = single_string_label(block, spans, CONNECTION_PARAMETER_BLOCK)?;
                if connection_parameters.contains_key(&name) {
                    return Err(syntax_error(
                        format!("Duplicate connection_parameter '{}'", name),
                        Some(name_span),
                    ));
                }
                connection_parameters.insert(name, parse_connection_parameter_block(block, spans)?);
            }
            Structure::Block(block) => {
                return Err(syntax_error(
                    format!("Unknown block type '{}'", block.ident.as_str()),
                    span_of(&block.ident, spans),
                ));
            }
            Structure::Attribute(attr) => {
                return Err(syntax_error(
                    format!("Unknown attribute '{}'", attr.key.as_str()),
                    span_of(&attr.key, spans),
                ));
            }
        }
    }

    Ok(SmdlFile {
        entities,
        domains,
        domain_templates,
        tenancy,
        connection_parameters,
    })
}

const CONNECTION_PARAMETER_BLOCK: &str = "connection_parameter";

fn parse_connection_parameter_block(
    block: &Block,
    spans: &FileSpanBuilder,
) -> Result<SmdlConnectionParameter, SmdlSyntaxError> {
    let (name, name_span) = single_string_label(block, spans, CONNECTION_PARAMETER_BLOCK)?;
    let mut value_type = None;

    for structure in block.body.iter() {
        match structure {
            Structure::Attribute(attr) => match attr.key.as_str() {
                "type" => value_type = Some(expect_string_attr(attr, spans)?),
                other => {
                    return Err(syntax_error(
                        format!("Unknown attribute '{}'", other),
                        span_of(&attr.key, spans),
                    ));
                }
            },
            Structure::Block(child) => {
                return Err(syntax_error(
                    format!("Unknown block type '{}'", child.ident.as_str()),
                    span_of(&child.ident, spans),
                ));
            }
        }
    }

    Ok(SmdlConnectionParameter {
        name: Spanned {
            value: name,
            span: name_span,
        },
        value_type,
        def_span: required_span(block, spans),
    })
}

fn nested_connection_parameter_error(child: &Block, spans: &FileSpanBuilder, owner: &str) -> SmdlSyntaxError {
    syntax_error(
        format!(
            "connection_parameter blocks are declared once per layer at the top level of a file, not inside a {}",
            owner
        ),
        span_of(&child.ident, spans),
    )
}

fn parse_tenancy_block(block: &Block, spans: &FileSpanBuilder) -> Result<SmdlTenancy, SmdlSyntaxError> {
    let mut row_filter: Option<SmdlTenantRowFilter> = None;

    for structure in block.body.iter() {
        match structure {
            Structure::Block(child) if child.ident.as_str() == "row_filter" => {
                if row_filter.is_some() {
                    return Err(syntax_error(
                        "Duplicate row_filter block: tenancy declares one row filter",
                        span_of(&child.ident, spans),
                    ));
                }
                row_filter = Some(parse_tenant_row_filter_block(child, spans)?);
            }
            // Reserved for v2. Name it, so an author following the published
            // design learns it is not ready rather than that it is unknown.
            Structure::Block(child) if child.ident.as_str() == "routing" => {
                return Err(syntax_error(
                    "tenancy 'routing' is not supported yet: schema and database routing arrive in v2, \
                     connection routing in v3. Use 'row_filter' for now.",
                    span_of(&child.ident, spans),
                ));
            }
            Structure::Block(child) => {
                return Err(syntax_error(
                    format!("Unknown block type '{}' in tenancy", child.ident.as_str()),
                    span_of(&child.ident, spans),
                ));
            }
            Structure::Attribute(attr) if attr.key.as_str() == "required" => {
                return Err(syntax_error(
                    "tenancy 'required' is not supported: declaring a tenancy block already makes \
                     tenancy required, and omitting the block is the only way to opt out.",
                    span_of(&attr.key, spans),
                ));
            }
            Structure::Attribute(attr) => {
                return Err(syntax_error(
                    format!("Unknown attribute '{}' in tenancy", attr.key.as_str()),
                    span_of(&attr.key, spans),
                ));
            }
        }
    }

    Ok(SmdlTenancy {
        row_filter,
        def_span: required_span(block, spans),
    })
}

fn parse_tenant_row_filter_block(
    block: &Block,
    spans: &FileSpanBuilder,
) -> Result<SmdlTenantRowFilter, SmdlSyntaxError> {
    let mut field: Option<Spanned<String>> = None;
    let mut shared_entities: Vec<Spanned<String>> = Vec::new();
    let mut entities: IndexMap<String, SmdlTenantEntityOverride> = IndexMap::new();

    for structure in block.body.iter() {
        match structure {
            Structure::Attribute(attr) => match attr.key.as_str() {
                "field" => field = Some(expect_string_attr(attr, spans)?),
                "shared_entities" => shared_entities = expect_string_array_attr(attr, spans)?,
                other => {
                    return Err(syntax_error(
                        format!("Unknown attribute '{}' in row_filter", other),
                        span_of(&attr.key, spans),
                    ));
                }
            },
            Structure::Block(child) if child.ident.as_str() == "entity" => {
                let (name, name_span) = single_string_label(child, spans, "entity")?;
                if entities.contains_key(&name) {
                    return Err(syntax_error(
                        format!("Duplicate tenancy entity override '{}'", name),
                        Some(name_span),
                    ));
                }
                entities.insert(name, parse_tenant_entity_override_block(child, spans)?);
            }
            Structure::Block(child) => {
                return Err(syntax_error(
                    format!("Unknown block type '{}' in row_filter", child.ident.as_str()),
                    span_of(&child.ident, spans),
                ));
            }
        }
    }

    Ok(SmdlTenantRowFilter {
        field,
        shared_entities,
        entities,
        def_span: required_span(block, spans),
    })
}

fn parse_tenant_entity_override_block(
    block: &Block,
    spans: &FileSpanBuilder,
) -> Result<SmdlTenantEntityOverride, SmdlSyntaxError> {
    let (entity_name, entity_name_span) = single_string_label(block, spans, "entity")?;
    let mut field: Option<Spanned<String>> = None;

    for structure in block.body.iter() {
        match structure {
            Structure::Attribute(attr) => match attr.key.as_str() {
                "field" => field = Some(expect_string_attr(attr, spans)?),
                // Reserved for v2. A field override covers the common case.
                "expr" => {
                    return Err(syntax_error(
                        "tenancy entity 'expr' is not supported yet: custom tenant filter expressions \
                         arrive in v2. Use 'field' to name this entity's ownership column.",
                        span_of(&attr.key, spans),
                    ));
                }
                other => {
                    return Err(syntax_error(
                        format!("Unknown attribute '{}' in tenancy entity override", other),
                        span_of(&attr.key, spans),
                    ));
                }
            },
            Structure::Block(child) => {
                return Err(syntax_error(
                    format!(
                        "Unknown block type '{}' in tenancy entity override",
                        child.ident.as_str()
                    ),
                    span_of(&child.ident, spans),
                ));
            }
        }
    }

    Ok(SmdlTenantEntityOverride {
        entity: Spanned {
            value: entity_name,
            span: entity_name_span,
        },
        field,
        def_span: required_span(block, spans),
    })
}

fn parse_entity_block(entity: &str, block: &Block, spans: &FileSpanBuilder) -> Result<SmdlEntity, SmdlSyntaxError> {
    let mut attrs = EntityAttrs::default();
    let mut dimensions = IndexMap::new();
    let mut measures = IndexMap::new();
    let mut relationships = IndexMap::new();

    for structure in block.body.iter() {
        match structure {
            Structure::Attribute(attr) => match attr.key.as_str() {
                "schema_name" => attrs.schema_name = Some(expect_string_attr(attr, spans)?),
                "table_name" => attrs.table_name = Some(expect_string_attr(attr, spans)?),
                "query" => attrs.query = Some(expect_sql_expression_attr(attr, spans)?),
                "csl_package" => attrs.csl_package = Some(expect_string_attr(attr, spans)?),
                "csl_block" => attrs.csl_block = Some(expect_string_attr(attr, spans)?),
                "label" => attrs.label = Some(expect_string_attr(attr, spans)?),
                "description" => attrs.description = Some(expect_string_attr(attr, spans)?),
                "synonyms" => attrs.synonyms = expect_string_array_attr(attr, spans)?,
                "primary_key" => attrs.primary_key = expect_string_array_attr(attr, spans)?,
                "time_dimension" => attrs.time_dimension = Some(expect_string_attr(attr, spans)?),
                other => {
                    return Err(syntax_error(
                        format!("Unknown attribute '{}'", other),
                        span_of(&attr.key, spans),
                    ));
                }
            },
            Structure::Block(child) => match child.ident.as_str() {
                "dimension" => {
                    let (name, child_name_span) = single_string_label(child, spans, "dimension")?;
                    if dimensions.contains_key(&name) {
                        // Duplicate labels are wrong values present in source, so keep
                        // the second label token as the diagnostic span.
                        return Err(syntax_error(
                            format!("Duplicate dimension '{}'", name),
                            Some(child_name_span),
                        ));
                    }
                    dimensions.insert(name, parse_dimension_block(child, spans)?);
                }
                "measure" => {
                    let (name, child_name_span) = single_string_label(child, spans, "measure")?;
                    if measures.contains_key(&name) {
                        // Duplicate labels are wrong values present in source, so keep
                        // the second label token as the diagnostic span.
                        return Err(syntax_error(
                            format!("Duplicate measure '{}'", name),
                            Some(child_name_span),
                        ));
                    }
                    // Named the way the provider names a measure in its errors.
                    let measure = parse_measure_block(child, spans).map_err(|err| SmdlSyntaxError {
                        message: format!("measure '{entity}.{name}': {}", err.message),
                        ..err
                    })?;
                    measures.insert(name, measure);
                }
                "relationship" => {
                    let (name, child_name_span) = single_string_label(child, spans, "relationship")?;
                    if relationships.contains_key(&name) {
                        // Duplicate labels are wrong values present in source, so keep
                        // the second label token as the diagnostic span.
                        return Err(syntax_error(
                            format!("Duplicate relationship '{}'", name),
                            Some(child_name_span),
                        ));
                    }
                    relationships.insert(name, parse_relationship_block(child, spans)?);
                }
                other => {
                    return Err(syntax_error(
                        format!("Unknown block type '{}'", other),
                        span_of(&child.ident, spans),
                    ));
                }
            },
        }
    }

    Ok(SmdlEntity {
        schema_name: attrs.schema_name,
        table_name: attrs.table_name,
        query: attrs.query,
        csl_package: attrs.csl_package,
        csl_block: attrs.csl_block,
        label: attrs.label,
        description: attrs.description,
        synonyms: attrs.synonyms,
        primary_key: attrs.primary_key,
        time_dimension: attrs.time_dimension,
        dimensions,
        measures,
        relationships,
        def_span: required_span(block, spans),
    })
}

fn parse_dimension_block(block: &Block, spans: &FileSpanBuilder) -> Result<SmdlDimension, SmdlSyntaxError> {
    let attrs = parse_field_attrs(
        block,
        spans,
        &["label", "type", "expr", "description", "synonyms", "hidden"],
    )?;
    let def_span = required_span(block, spans);
    Ok(SmdlDimension {
        label: attrs.label,
        data_type: attrs
            .data_type
            .ok_or_else(|| syntax_error("Missing required attribute 'type'", Some(def_span)))?,
        expr: attrs
            .expr
            .ok_or_else(|| syntax_error("Missing required attribute 'expr'", Some(def_span)))?,
        description: attrs.description,
        synonyms: attrs.synonyms,
        hidden: attrs.hidden,
        def_span,
    })
}

fn parse_measure_block(block: &Block, spans: &FileSpanBuilder) -> Result<SmdlMeasure, SmdlSyntaxError> {
    let attrs = parse_field_attrs(
        block,
        spans,
        &[
            "label",
            "type",
            "expr",
            "aggregation_type",
            "description",
            "synonyms",
            "hidden",
            "filter",
            "window",
            "grain_to_date",
            "time_dimension",
            NON_ADDITIVE_BLOCK,
        ],
    )?;
    let non_additive = parse_measure_non_additive(block, spans)?;
    let def_span = required_span(block, spans);
    Ok(SmdlMeasure {
        label: attrs.label,
        data_type: attrs
            .data_type
            .ok_or_else(|| syntax_error("Missing required attribute 'type'", Some(def_span)))?,
        expr: attrs
            .expr
            .ok_or_else(|| syntax_error("Missing required attribute 'expr'", Some(def_span)))?,
        aggregation_type: attrs.aggregation_type,
        description: attrs.description,
        synonyms: attrs.synonyms,
        hidden: attrs.hidden,
        filter: attrs.filter,
        window: attrs.window,
        grain_to_date: attrs.grain_to_date,
        time_dimension: attrs.time_dimension,
        non_additive,
        def_span,
    })
}

const NON_ADDITIVE_BLOCK: &str = "non_additive";

/// The measure's `non_additive` block, if it has one; a second one is an error.
fn parse_measure_non_additive(
    measure: &Block,
    spans: &FileSpanBuilder,
) -> Result<Option<SmdlNonAdditive>, SmdlSyntaxError> {
    let mut non_additive = None;
    for child in measure
        .body
        .iter()
        .filter_map(Structure::as_block)
        .filter(|child| child.ident.as_str() == NON_ADDITIVE_BLOCK)
    {
        if non_additive.is_some() {
            return Err(syntax_error(
                "Duplicate non_additive block: a measure declares one",
                span_of(&child.ident, spans),
            ));
        }
        non_additive = Some(parse_non_additive_block(child, spans)?);
    }
    Ok(non_additive)
}

fn parse_non_additive_block(block: &Block, spans: &FileSpanBuilder) -> Result<SmdlNonAdditive, SmdlSyntaxError> {
    if let Some(label) = block.labels.first() {
        return Err(syntax_error("non_additive blocks take no label", span_of(label, spans)));
    }
    let mut dimension = None;
    let mut window_choice = None;
    let mut window_groupings = Vec::new();
    for structure in block.body.iter() {
        match structure {
            Structure::Attribute(attr) => match attr.key.as_str() {
                "dimension" => dimension = Some(expect_string_attr(attr, spans)?),
                "window_choice" => window_choice = Some(expect_string_attr(attr, spans)?),
                "window_groupings" => window_groupings = expect_string_array_attr(attr, spans)?,
                other => {
                    return Err(syntax_error(
                        format!("Unknown attribute '{}' in non_additive", other),
                        span_of(&attr.key, spans),
                    ));
                }
            },
            Structure::Block(child) => {
                return Err(syntax_error(
                    format!("Unknown block type '{}' in non_additive", child.ident.as_str()),
                    span_of(&child.ident, spans),
                ));
            }
        }
    }
    Ok(SmdlNonAdditive {
        dimension,
        window_choice,
        window_groupings,
        def_span: required_span(block, spans),
    })
}

fn parse_relationship_block(block: &Block, spans: &FileSpanBuilder) -> Result<SmdlRelationship, SmdlSyntaxError> {
    let attrs = parse_field_attrs(block, spans, &["label", "type", "expr", "description"])?;
    let def_span = required_span(block, spans);
    Ok(SmdlRelationship {
        label: attrs.label,
        join_type: attrs
            .join_type
            .ok_or_else(|| syntax_error("Missing required attribute 'type'", Some(def_span)))?,
        expr: attrs
            .expr
            .ok_or_else(|| syntax_error("Missing required attribute 'expr'", Some(def_span)))?,
        description: attrs.description,
        def_span,
    })
}

fn parse_domain_block(block: &Block, spans: &FileSpanBuilder, source: &str) -> Result<SmdlDomain, SmdlSyntaxError> {
    let (domain_name, domain_name_span) = single_string_label(block, spans, "domain")?;
    let mut attrs = DomainAttrs::default();
    let mut entities = IndexMap::new();
    let mut filters = IndexMap::new();

    for structure in block.body.iter() {
        match structure {
            Structure::Attribute(attr) => match attr.key.as_str() {
                "label" => attrs.label = Some(expect_string_attr(attr, spans)?),
                "description" => attrs.description = Some(expect_string_attr(attr, spans)?),
                "template" => attrs.template = Some(expect_string_attr(attr, spans)?),
                "values" => {
                    let (values, values_span) = expect_template_values_attr(attr, spans)?;
                    attrs.values = values;
                    attrs.values_span = Some(values_span);
                }
                other => {
                    return Err(syntax_error(
                        format!("Unknown attribute '{}'", other),
                        span_of(&attr.key, spans),
                    ));
                }
            },
            Structure::Block(child) => match child.ident.as_str() {
                "entity" => {
                    let (name, child_name_span) = single_string_label(child, spans, "entity")?;
                    if entities.contains_key(&name) {
                        return Err(syntax_error(
                            format!("Duplicate domain entity '{}'", name),
                            Some(child_name_span),
                        ));
                    }
                    entities.insert(name, parse_domain_entity_block(child, spans)?);
                }
                "filter" => {
                    let (name, child_name_span) = single_string_label(child, spans, "filter")?;
                    if filters.contains_key(&name) {
                        return Err(syntax_error(
                            format!("Duplicate domain filter '{}'", name),
                            Some(child_name_span),
                        ));
                    }
                    filters.insert(name, parse_domain_filter_block(child, spans, source)?);
                }
                CONNECTION_PARAMETER_BLOCK => return Err(nested_connection_parameter_error(child, spans, "domain")),
                other => {
                    return Err(syntax_error(
                        format!("Unknown block type '{}'", other),
                        span_of(&child.ident, spans),
                    ));
                }
            },
        }
    }

    Ok(SmdlDomain {
        name: Spanned {
            value: domain_name,
            span: domain_name_span,
        },
        label: attrs.label,
        description: attrs.description,
        template: attrs.template,
        values: attrs.values,
        values_span: attrs.values_span,
        entities,
        filters,
        def_span: required_span(block, spans),
    })
}

fn parse_domain_template_block(
    block: &Block,
    spans: &FileSpanBuilder,
    source: &str,
) -> Result<SmdlDomainTemplate, SmdlSyntaxError> {
    let (template_name, template_name_span) = single_string_label(block, spans, "domain_template")?;
    let mut parameters = IndexMap::new();
    let mut entities = IndexMap::new();
    let mut filters = IndexMap::new();

    for structure in block.body.iter() {
        match structure {
            Structure::Attribute(attr) => {
                return Err(syntax_error(
                    format!("Unknown attribute '{}'", attr.key.as_str()),
                    span_of(&attr.key, spans),
                ));
            }
            Structure::Block(child) => match child.ident.as_str() {
                "parameter" => {
                    let (name, child_name_span) = single_string_label(child, spans, "parameter")?;
                    if parameters.contains_key(&name) {
                        return Err(syntax_error(
                            format!("Duplicate domain_template parameter '{}'", name),
                            Some(child_name_span),
                        ));
                    }
                    parameters.insert(name, parse_domain_template_parameter_block(child, spans)?);
                }
                "entity" => {
                    let (name, child_name_span) = single_string_label(child, spans, "entity")?;
                    if entities.contains_key(&name) {
                        return Err(syntax_error(
                            format!("Duplicate domain_template entity '{}'", name),
                            Some(child_name_span),
                        ));
                    }
                    entities.insert(name, parse_domain_entity_block(child, spans)?);
                }
                "filter" => {
                    let (name, child_name_span) = single_string_label(child, spans, "filter")?;
                    if filters.contains_key(&name) {
                        return Err(syntax_error(
                            format!("Duplicate domain_template filter '{}'", name),
                            Some(child_name_span),
                        ));
                    }
                    filters.insert(name, parse_domain_filter_block(child, spans, source)?);
                }
                CONNECTION_PARAMETER_BLOCK => {
                    return Err(nested_connection_parameter_error(child, spans, "domain_template"))
                }
                other => {
                    return Err(syntax_error(
                        format!("Unknown block type '{}'", other),
                        span_of(&child.ident, spans),
                    ));
                }
            },
        }
    }

    Ok(SmdlDomainTemplate {
        name: Spanned {
            value: template_name,
            span: template_name_span,
        },
        parameters,
        entities,
        filters,
        def_span: required_span(block, spans),
    })
}

fn parse_domain_entity_block(block: &Block, spans: &FileSpanBuilder) -> Result<SmdlDomainEntity, SmdlSyntaxError> {
    let (entity_name, entity_name_span) = single_string_label(block, spans, "entity")?;
    let mut include: Option<(Vec<Spanned<String>>, Span)> = None;
    let mut exclude: Option<(Vec<Spanned<String>>, Span)> = None;

    for structure in block.body.iter() {
        match structure {
            Structure::Attribute(attr) => match attr.key.as_str() {
                "include" => {
                    include = Some((
                        expect_string_array_attr(attr, spans)?,
                        required_span(&attr.value, spans),
                    ))
                }
                "exclude" => {
                    exclude = Some((
                        expect_string_array_attr(attr, spans)?,
                        required_span(&attr.value, spans),
                    ))
                }
                other => {
                    return Err(syntax_error(
                        format!("Unknown attribute '{}'", other),
                        span_of(&attr.key, spans),
                    ));
                }
            },
            Structure::Block(child) => {
                return Err(syntax_error(
                    format!("Unknown block type '{}'", child.ident.as_str()),
                    span_of(&child.ident, spans),
                ));
            }
        }
    }

    let field_selection = match (include, exclude) {
        (None, None) => SmdlFieldSelection::All,
        (Some((fields, span)), None) => SmdlFieldSelection::Include { fields, span },
        (None, Some((fields, span))) => SmdlFieldSelection::Exclude { fields, span },
        (Some(_), Some((_, span))) => {
            return Err(syntax_error(
                "Domain entity cannot define both 'include' and 'exclude'",
                Some(span),
            ));
        }
    };

    Ok(SmdlDomainEntity {
        entity: Spanned {
            value: entity_name,
            span: entity_name_span,
        },
        field_selection,
        def_span: required_span(block, spans),
    })
}

fn parse_domain_filter_block(
    block: &Block,
    spans: &FileSpanBuilder,
    source: &str,
) -> Result<SmdlDomainFilter, SmdlSyntaxError> {
    let (filter_name, filter_name_span) = single_string_label(block, spans, "filter")?;
    let mut attrs = DomainFilterAttrs::default();

    for structure in block.body.iter() {
        match structure {
            Structure::Attribute(attr) => match attr.key.as_str() {
                "expr" => attrs.expr = Some(expect_domain_filter_expr_attr(attr, spans, source)?),
                "unfiltered" => attrs.unfiltered = expect_string_array_attr(attr, spans)?,
                other => {
                    return Err(syntax_error(
                        format!("Unknown attribute '{}'", other),
                        span_of(&attr.key, spans),
                    ));
                }
            },
            Structure::Block(child) => {
                return Err(syntax_error(
                    format!("Unknown block type '{}'", child.ident.as_str()),
                    span_of(&child.ident, spans),
                ));
            }
        }
    }

    let def_span = required_span(block, spans);
    Ok(SmdlDomainFilter {
        name: Spanned {
            value: filter_name,
            span: filter_name_span,
        },
        expr: attrs
            .expr
            .ok_or_else(|| syntax_error("Missing required attribute 'expr'", Some(def_span)))?,
        unfiltered: attrs.unfiltered,
        def_span,
    })
}

fn parse_domain_template_parameter_block(
    block: &Block,
    spans: &FileSpanBuilder,
) -> Result<SmdlDomainTemplateParameter, SmdlSyntaxError> {
    let (parameter_name, parameter_name_span) = single_string_label(block, spans, "parameter")?;
    let mut attrs = DomainTemplateParameterAttrs::default();

    for structure in block.body.iter() {
        match structure {
            Structure::Attribute(attr) => match attr.key.as_str() {
                "type" => attrs.value_type = Some(expect_string_attr(attr, spans)?),
                other => {
                    return Err(syntax_error(
                        format!("Unknown attribute '{}'", other),
                        span_of(&attr.key, spans),
                    ));
                }
            },
            Structure::Block(child) => {
                return Err(syntax_error(
                    format!("Unknown block type '{}'", child.ident.as_str()),
                    span_of(&child.ident, spans),
                ));
            }
        }
    }

    let def_span = required_span(block, spans);
    Ok(SmdlDomainTemplateParameter {
        name: Spanned {
            value: parameter_name,
            span: parameter_name_span,
        },
        value_type: attrs
            .value_type
            .ok_or_else(|| syntax_error("Missing required attribute 'type'", Some(def_span)))?,
        def_span,
    })
}

/// Reads the attributes named in `allowed`. A child block named there is skipped for the caller to
/// parse; any other attribute or block is an error.
fn parse_field_attrs(block: &Block, spans: &FileSpanBuilder, allowed: &[&str]) -> Result<FieldAttrs, SmdlSyntaxError> {
    let mut attrs = FieldAttrs::default();
    for structure in block.body.iter() {
        match structure {
            Structure::Attribute(attr) => match attr.key.as_str() {
                "label" if allowed.contains(&"label") => attrs.label = Some(expect_string_attr(attr, spans)?),
                "type" if allowed.contains(&"type") => {
                    let value = expect_string_attr(attr, spans)?;
                    if block.ident.as_str() == "relationship" {
                        attrs.join_type = Some(value);
                    } else {
                        attrs.data_type = Some(value);
                    }
                }
                "expr" if allowed.contains(&"expr") => attrs.expr = Some(expect_sql_expression_attr(attr, spans)?),
                "aggregation_type" if allowed.contains(&"aggregation_type") => {
                    attrs.aggregation_type = Some(expect_string_attr(attr, spans)?)
                }
                "description" if allowed.contains(&"description") => {
                    attrs.description = Some(expect_string_attr(attr, spans)?)
                }
                "synonyms" if allowed.contains(&"synonyms") => attrs.synonyms = expect_string_array_attr(attr, spans)?,
                "hidden" if allowed.contains(&"hidden") => attrs.hidden = Some(expect_bool_attr(attr, spans)?),
                "filter" if allowed.contains(&"filter") => {
                    attrs.filter = Some(expect_sql_expression_attr(attr, spans)?)
                }
                "window" if allowed.contains(&"window") => attrs.window = Some(expect_string_attr(attr, spans)?),
                "grain_to_date" if allowed.contains(&"grain_to_date") => {
                    attrs.grain_to_date = Some(expect_string_attr(attr, spans)?)
                }
                "time_dimension" if allowed.contains(&"time_dimension") => {
                    attrs.time_dimension = Some(expect_string_attr(attr, spans)?)
                }
                other => {
                    return Err(syntax_error(
                        format!("Unknown attribute '{}'", other),
                        span_of(&attr.key, spans),
                    ));
                }
            },
            Structure::Block(child) if allowed.contains(&child.ident.as_str()) => {}
            Structure::Block(child) => {
                return Err(syntax_error(
                    format!("Unknown block type '{}'", child.ident.as_str()),
                    span_of(&child.ident, spans),
                ));
            }
        }
    }
    Ok(attrs)
}

fn single_string_label(
    block: &Block,
    spans: &FileSpanBuilder,
    block_type: &str,
) -> Result<(String, Span), SmdlSyntaxError> {
    if block.labels.len() != 1 || !block.labels[0].is_string() {
        return Err(syntax_error(
            format!("{} blocks require exactly one string label", block_type),
            span_of(&block.ident, spans),
        ));
    }
    Ok((
        block.labels[0].as_str().to_string(),
        required_span(&block.labels[0], spans),
    ))
}

fn expect_string_attr(
    attr: &hcl::edit::structure::Attribute,
    spans: &FileSpanBuilder,
) -> Result<Spanned<String>, SmdlSyntaxError> {
    let span = required_span(&attr.value, spans);
    let value = string_value(&attr.value).ok_or_else(|| {
        syntax_error(
            format!("Attribute '{}' must be a string", attr.key.as_str()),
            Some(span),
        )
    })?;
    Ok(Spanned { value, span })
}

fn expect_sql_expression_attr(
    attr: &hcl::edit::structure::Attribute,
    spans: &FileSpanBuilder,
) -> Result<Spanned<String>, SmdlSyntaxError> {
    if reads_connection_parameter(&attr.value) {
        return Err(connection_parameter_outside_domain_filter_error(&attr.value, spans));
    }
    expect_string_attr(attr, spans)
}

fn connection_parameter_outside_domain_filter_error(expr: &EditExpression, spans: &FileSpanBuilder) -> SmdlSyntaxError {
    syntax_error(
        "connection parameters are allowed only in domain filters: ${connection.params.<name>} cannot be used here",
        Some(required_span(expr, spans)),
    )
}

fn reads_connection_parameter(expr: &EditExpression) -> bool {
    expr.as_template().is_some_and(|template| {
        template.iter().any(|element| match element {
            TemplateElement::Interpolation(interpolation) => is_connection_traversal(&interpolation.expr),
            _ => false,
        })
    })
}

fn is_connection_traversal(expr: &EditExpression) -> bool {
    expr.as_traversal()
        .and_then(|traversal| traversal.expr.as_variable())
        .is_some_and(|variable| variable.as_str() == "connection")
}

fn expect_domain_filter_expr_attr(
    attr: &hcl::edit::structure::Attribute,
    spans: &FileSpanBuilder,
    source: &str,
) -> Result<Spanned<String>, SmdlSyntaxError> {
    let span = required_span(&attr.value, spans);
    let value = domain_filter_expr_value(&attr.value, source).ok_or_else(|| {
        syntax_error(
            format!("Attribute '{}' must be a string", attr.key.as_str()),
            Some(span),
        )
    })?;
    Ok(Spanned { value, span })
}

fn domain_filter_expr_value(expr: &EditExpression, source: &str) -> Option<String> {
    if let Some(value) = expr.as_str() {
        return Some(value.to_string());
    }

    expr.as_template()
        .and_then(|template| lossless_template_value(template, source))
}

fn lossless_template_value(template: &EditTemplate, source: &str) -> Option<String> {
    let mut value = String::new();

    for element in template.iter() {
        match element {
            TemplateElement::Literal(literal) => value.push_str(literal.as_ref()),
            TemplateElement::Interpolation(_) | TemplateElement::Directive(_) => {
                let range = element.span()?;
                value.push_str(source.get(range)?);
            }
        }
    }

    Some(value)
}

fn expect_bool_attr(
    attr: &hcl::edit::structure::Attribute,
    spans: &FileSpanBuilder,
) -> Result<Spanned<bool>, SmdlSyntaxError> {
    let span = required_span(&attr.value, spans);
    let Some(value) = attr.value.as_bool() else {
        return Err(syntax_error(
            format!("Attribute '{}' must be a boolean", attr.key.as_str()),
            Some(span),
        ));
    };
    Ok(Spanned { value, span })
}

fn expect_string_array_attr(
    attr: &hcl::edit::structure::Attribute,
    spans: &FileSpanBuilder,
) -> Result<Vec<Spanned<String>>, SmdlSyntaxError> {
    let value_span = required_span(&attr.value, spans);
    let Some(array) = attr.value.as_array() else {
        return Err(syntax_error(
            format!("Attribute '{}' must be an array of strings", attr.key.as_str()),
            Some(value_span),
        ));
    };
    array
        .iter()
        .map(|expr| {
            let span = required_span(expr, spans);
            let value = string_value(expr).ok_or_else(|| {
                syntax_error(
                    format!("Attribute '{}' must be an array of strings", attr.key.as_str()),
                    Some(span),
                )
            })?;
            Ok(Spanned { value, span })
        })
        .collect()
}

fn expect_template_values_attr(
    attr: &hcl::edit::structure::Attribute,
    spans: &FileSpanBuilder,
) -> Result<(IndexMap<String, SmdlDomainTemplateValue>, Span), SmdlSyntaxError> {
    let value_span = required_span(&attr.value, spans);
    let Some(object) = attr.value.as_object() else {
        return Err(syntax_error(
            format!("Attribute '{}' must be an object", attr.key.as_str()),
            Some(value_span),
        ));
    };

    let mut values = IndexMap::new();
    for (key, value) in object.iter() {
        let parameter = object_key_name(key, spans).ok_or_else(|| {
            syntax_error(
                format!(
                    "Attribute '{}' values must use string or identifier keys",
                    attr.key.as_str()
                ),
                span_of(key, spans),
            )
        })?;
        if values.contains_key(&parameter.value) {
            return Err(syntax_error(
                format!("Duplicate template value '{}'", parameter.value),
                Some(parameter.span),
            ));
        }
        let value = template_value_literal(&parameter.value, value.expr(), spans)?;
        values.insert(parameter.value.clone(), SmdlDomainTemplateValue { parameter, value });
    }

    Ok((values, value_span))
}

fn object_key_name(key: &ObjectKey, spans: &FileSpanBuilder) -> Option<Spanned<String>> {
    let span = required_span(key, spans);
    let value = match key {
        ObjectKey::Ident(ident) => ident.value().as_str().to_string(),
        ObjectKey::Expression(expr) => string_value(expr)?,
    };
    Some(Spanned { value, span })
}

fn template_value_literal(
    parameter: &str,
    expr: &EditExpression,
    spans: &FileSpanBuilder,
) -> Result<Spanned<SmdlDomainTemplateValueLiteral>, SmdlSyntaxError> {
    let span = required_span(expr, spans);
    if reads_connection_parameter(expr) {
        return Err(connection_parameter_outside_domain_filter_error(expr, spans));
    }
    if let Some(value) = string_value(expr) {
        return Ok(Spanned {
            value: SmdlDomainTemplateValueLiteral::Text(value),
            span,
        });
    }
    if let Some(value) = number_literal_value(expr) {
        return Ok(Spanned {
            value: SmdlDomainTemplateValueLiteral::Number(value),
            span,
        });
    }
    if let Some(value) = expr.as_bool() {
        return Ok(Spanned {
            value: SmdlDomainTemplateValueLiteral::Bool(value),
            span,
        });
    }

    Err(syntax_error(
        format!("Template value '{}' must be a string, number, or boolean", parameter),
        Some(span),
    ))
}

fn number_literal_value(expr: &EditExpression) -> Option<String> {
    if let Some(value) = expr.as_number() {
        return Some(value.to_string());
    }

    let unary = expr.as_unary_op()?;
    if unary.operator.value() != &UnaryOperator::Neg {
        return None;
    }

    let value = unary.expr.as_number()?;
    Some(format!("-{}", value))
}

fn string_value(expr: &EditExpression) -> Option<String> {
    if let Some(value) = expr.as_str() {
        return Some(value.to_string());
    }
    if expr.is_template() {
        let expr: hcl::Expression = expr.clone().into();
        if let Some(value) = expr
            .evaluate(&HclEvalContext::new())
            .ok()
            .and_then(|value| value.as_str().map(ToOwned::to_owned))
        {
            return Some(value);
        }
        let encoded = expr.to_string();
        return Some(
            encoded
                .strip_prefix('"')
                .and_then(|value| value.strip_suffix('"'))
                .map(ToOwned::to_owned)
                .unwrap_or(encoded),
        );
    }
    None
}

fn required_span<T: HclSpan>(node: &T, spans: &FileSpanBuilder) -> Span {
    span_of(node, spans).unwrap_or_else(|| spans.span(0..0))
}

fn span_of<T: HclSpan>(node: &T, spans: &FileSpanBuilder) -> Option<Span> {
    node.span().map(|range: Range<usize>| spans.span(range))
}

fn span_for_parse_error_offset(content: &str, offset: usize, spans: &FileSpanBuilder) -> Option<Span> {
    if content.is_empty() {
        return None;
    }

    if offset == content.len() {
        let (start, ch) = content.char_indices().next_back()?;
        return Some(spans.span(start..start + ch.len_utf8()));
    }

    if offset > content.len() || !content.is_char_boundary(offset) {
        return None;
    }

    let ch = content[offset..].chars().next()?;
    Some(spans.span(offset..offset + ch.len_utf8()))
}

fn syntax_error(message: impl Into<String>, span: Option<Span>) -> SmdlSyntaxError {
    SmdlSyntaxError {
        message: message.into(),
        span,
    }
}

/// Convert SMDL data type strings to our internal DataType enum
pub fn parse_data_type(type_str: &str) -> Result<crate::metadata::types::DataType, String> {
    match type_str.to_lowercase().as_str() {
        "text" => Ok(crate::metadata::types::DataType::Text),
        "integer" => Ok(crate::metadata::types::DataType::Integer),
        "float" => Ok(crate::metadata::types::DataType::Float),
        "number" => Ok(crate::metadata::types::DataType::Number),
        "decimal" => Ok(crate::metadata::types::DataType::Decimal),
        "date" => Ok(crate::metadata::types::DataType::Date),
        "datetime" => Ok(crate::metadata::types::DataType::Datetime),
        "bool" => Ok(crate::metadata::types::DataType::Boolean),
        _ => Err(format!("Unknown data type: {}", type_str)),
    }
}

/// Convert SMDL aggregation type strings to our internal AggregationType enum
pub fn parse_aggregation_type(agg_str: &str) -> Result<crate::metadata::types::AggregationType, String> {
    match agg_str.to_lowercase().as_str() {
        "sum" => Ok(crate::metadata::types::AggregationType::Sum),
        "count" => Ok(crate::metadata::types::AggregationType::Count),
        "count_distinct" => Ok(crate::metadata::types::AggregationType::CountDistinct),
        "avg" => Ok(crate::metadata::types::AggregationType::Avg),
        "min" => Ok(crate::metadata::types::AggregationType::Min),
        "max" => Ok(crate::metadata::types::AggregationType::Max),
        "median" => Ok(crate::metadata::types::AggregationType::Median),
        "custom" => Ok(crate::metadata::types::AggregationType::Custom),
        _ => Err(format!("Unknown aggregation type: {}", agg_str)),
    }
}

/// Convert SMDL join type strings to our internal JoinType enum
pub fn parse_join_type(join_str: &str) -> Result<crate::metadata::types::JoinType, String> {
    match join_str.to_lowercase().as_str() {
        "one-to-one" | "one_to_one" | "onetoone" => Ok(crate::metadata::types::JoinType::OneToOne),
        "one-to-many" | "one_to_many" | "onetomany" => Ok(crate::metadata::types::JoinType::OneToMany),
        "many-to-one" | "many_to_one" | "manytoone" => Ok(crate::metadata::types::JoinType::ManyToOne),
        _ => Err(format!("Unknown join type: {}", join_str)),
    }
}

/// Extract target entity name from join expression
/// For expressions like "orders.customer_id = customers.customer_id", extracts "customer"
/// The source_entity parameter is used to filter out the entity where the relationship is defined
/// TODO: this should be moved into metadata and use DataFusion parser to initialize
pub fn extract_target_entity(join_expr: &str, source_entity: &str) -> Result<String, String> {
    // Look for patterns like "table1.field = table2.field" or "table2.field = table1.field"
    // Split on '=' and analyze both sides
    let parts: Vec<&str> = join_expr.split('=').map(|s| s.trim()).collect();
    if parts.len() < 2 {
        return Err(format!("Invalid join expression format: {}", join_expr));
    }

    // Extract table names from both sides (only look at first two parts for the join condition)
    let mut table_names = Vec::new();
    for part in &parts[0..2] {
        if let Some(dot_pos) = part.find('.') {
            let table_name = &part[..dot_pos].trim();
            table_names.push(table_name.to_string());
        }
    }

    if table_names.len() == 2 {
        // Return the entity that is NOT the source entity
        // This handles expressions written in either order:
        // "source.field = target.field" or "target.field = source.field"
        if table_names[0] == source_entity {
            Ok(table_names[1].clone())
        } else if table_names[1] == source_entity {
            Ok(table_names[0].clone())
        } else {
            // If neither matches the source entity, default to the second one
            // This maintains backwards compatibility with existing code
            Ok(table_names[1].clone())
        }
    } else {
        Err(format!("Could not extract target entity from: {}", join_expr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_entity(hcl: &str) -> SmdlEntity {
        let file = SmdlFile::parse_standalone(hcl).expect("HCL should parse");
        file.entities.into_iter().next().expect("at least one entity").1
    }

    #[test]
    fn parses_cumulative_measure_fields() {
        let entity = parse_entity(
            r#"
            entity "orders" {
                time_dimension = "order_date"
                dimension "order_date" {
                    type = "date"
                    expr = "order_date"
                }
                measure "revenue_mtd" {
                    type = "number"
                    expr = "revenue"
                    grain_to_date = "month"
                    time_dimension = "ship_date"
                }
                measure "revenue_7d" {
                    type = "number"
                    expr = "revenue"
                    window = "7 days"
                }
            }
        "#,
        );
        assert_eq!(entity.time_dimension.unwrap().value, "order_date");
        assert_eq!(
            entity.measures["revenue_mtd"].grain_to_date.as_ref().unwrap().value,
            "month"
        );
        assert_eq!(
            entity.measures["revenue_mtd"].time_dimension.as_ref().unwrap().value,
            "ship_date"
        );
        assert_eq!(entity.measures["revenue_7d"].window.as_ref().unwrap().value, "7 days");
    }

    #[test]
    fn parses_non_additive_block_with_spans() {
        let hcl = r#"
entity "accounts" {
  measure "ending_balance" {
    type             = "number"
    aggregation_type = "sum"
    expr             = "balance"
    non_additive {
      dimension        = "date"
      window_choice    = "last"
      window_groupings = ["account_id", "region"]
    }
  }
  measure "opening_balance" {
    type             = "number"
    aggregation_type = "sum"
    expr             = "balance"
    non_additive {}
  }
  measure "deposits" {
    type             = "number"
    aggregation_type = "sum"
    expr             = "deposits"
  }
}
"#;
        let (file, map) = parse_with_map(hcl);
        let measures = &file.entities["accounts"].measures;
        let snippet = |span| map.snippet(span).unwrap();

        let block = measures["ending_balance"].non_additive.as_ref().unwrap();
        let dimension = block.dimension.as_ref().unwrap();
        let window_choice = block.window_choice.as_ref().unwrap();
        assert_eq!(
            (dimension.value.as_str(), snippet(dimension.span)),
            ("date", "\"date\"")
        );
        assert_eq!(
            (window_choice.value.as_str(), snippet(window_choice.span)),
            ("last", "\"last\"")
        );
        assert_eq!(
            block
                .window_groupings
                .iter()
                .map(|grouping| (grouping.value.as_str(), snippet(grouping.span)))
                .collect::<Vec<_>>(),
            [("account_id", "\"account_id\""), ("region", "\"region\"")]
        );
        assert!(snippet(block.def_span).starts_with("non_additive {"));

        // Missing fields are the provider's to report, with the measure's name.
        let empty = measures["opening_balance"].non_additive.as_ref().unwrap();
        assert!(empty.dimension.is_none() && empty.window_choice.is_none() && empty.window_groupings.is_empty());
        assert!(measures["deposits"].non_additive.is_none());
    }

    #[test]
    fn rejects_malformed_non_additive_blocks() {
        // (measure body after expr, message, text the error points at, which occurrence of that text)
        for (body, message, snippet, occurrence) in [
            (
                "non_additive {\n window_choice = \"last\"\n}\nnon_additive {\n window_choice = \"first\"\n}",
                "Duplicate non_additive block: a measure declares one",
                "non_additive",
                1,
            ),
            (
                "non_additive \"x\" {\n}",
                "non_additive blocks take no label",
                "\"x\"",
                0,
            ),
            (
                "non_additive {\n window = \"last\"\n}",
                "Unknown attribute 'window' in non_additive",
                "window",
                0,
            ),
            (
                "non_additive {\n filter {\n }\n}",
                "Unknown block type 'filter' in non_additive",
                "filter",
                0,
            ),
            (
                "non_additive {\n window_choice = 1\n}",
                "Attribute 'window_choice' must be a string",
                "1",
                0,
            ),
            (
                "non_additive {\n dimension = [\"date\"]\n}",
                "Attribute 'dimension' must be a string",
                "[\"date\"]",
                0,
            ),
            (
                "non_additive {\n window_groupings = \"region\"\n}",
                "Attribute 'window_groupings' must be an array of strings",
                "\"region\"",
                0,
            ),
            (
                "non_additive = \"last\"",
                "Unknown attribute 'non_additive'",
                "non_additive",
                0,
            ),
        ] {
            let hcl = format!(
                "entity \"accounts\" {{\n  measure \"ending_balance\" {{\n    type = \"number\"\n    \
                 aggregation_type = \"sum\"\n    expr = \"balance\"\n{body}\n  }}\n}}\n"
            );
            let (err, expected_span, _) = parse_err_with_nth_expected_span(&hcl, snippet, occurrence);
            assert_eq!(err.message, format!("measure 'accounts.ending_balance': {message}"));
            assert_eq!(err.span, Some(expected_span), "{message}");
        }
    }

    fn parse_with_map(hcl: &str) -> (SmdlFile, SourceMap) {
        let mut map = SourceMap::default();
        let spans = map.add_file("test.smdl".to_string(), hcl.to_string());
        let file = SmdlFile::parse(hcl, &spans).expect("HCL should parse");
        (file, map)
    }

    fn parse_err_with_expected_span(hcl: &str, expected_snippet: &str) -> (SmdlSyntaxError, Span, SourceMap) {
        parse_err_with_nth_expected_span(hcl, expected_snippet, 0)
    }

    fn parse_err_with_nth_expected_span(
        hcl: &str,
        expected_snippet: &str,
        occurrence: usize,
    ) -> (SmdlSyntaxError, Span, SourceMap) {
        let mut map = SourceMap::default();
        let spans = map.add_file("test.smdl".to_string(), hcl.to_string());
        let start = hcl
            .match_indices(expected_snippet)
            .nth(occurrence)
            .map(|(start, _)| start)
            .unwrap();
        let expected_span = spans.span(start..start + expected_snippet.len());
        let err = SmdlFile::parse(hcl, &spans).expect_err("HCL should fail");
        (err, expected_span, map)
    }

    fn parse_err_with_expected_block_span(hcl: &str, block_header: &str) -> (SmdlSyntaxError, Span, SourceMap) {
        let mut map = SourceMap::default();
        let spans = map.add_file("test.smdl".to_string(), hcl.to_string());
        let start = hcl.find(block_header).unwrap();
        let end = matching_block_end(hcl, start);
        let expected_span = spans.span(start..end);
        let err = SmdlFile::parse(hcl, &spans).expect_err("HCL should fail");
        (err, expected_span, map)
    }

    fn span_for_snippet(hcl: &str, spans: &FileSpanBuilder, snippet: &str) -> Span {
        let start = hcl.find(snippet).unwrap();
        spans.span(start..start + snippet.len())
    }

    fn span_for_block_header(hcl: &str, spans: &FileSpanBuilder, block_header: &str) -> Span {
        let start = hcl.find(block_header).unwrap();
        let end = matching_block_end(hcl, start);
        spans.span(start..end)
    }

    fn matching_block_end(hcl: &str, block_start: usize) -> usize {
        let mut depth = 0usize;
        let mut seen_open = false;
        for (relative_idx, ch) in hcl[block_start..].char_indices() {
            match ch {
                '{' => {
                    seen_open = true;
                    depth += 1;
                }
                '}' if seen_open => {
                    depth -= 1;
                    if depth == 0 {
                        return block_start + relative_idx + ch.len_utf8();
                    }
                }
                _ => {}
            }
        }
        panic!("block starting at {block_start} did not close");
    }

    fn assert_concise_parse_message(message: &str) {
        assert!(!message.contains('\n'), "{message}");
        assert!(!message.contains("-->"), "{message}");
    }

    #[test]
    fn malformed_hcl_error_carries_span() {
        let hcl = r#"
entity "orders" {
  table_name =
}
"#;
        let mut map = SourceMap::default();
        let spans = map.add_file("test.smdl".to_string(), hcl.to_string());
        let err = SmdlFile::parse(hcl, &spans).expect_err("HCL should fail");
        let span = err.span.expect("parse error should include a span");

        assert_concise_parse_message(&err.message);
        assert!(map.snippet(span).is_some_and(|snippet| !snippet.is_empty()));
        assert!(map.lookup(span.start).is_some());
    }

    #[test]
    fn unclosed_block_error_span_clamps_to_eof() {
        let hcl = r#"entity "orders" {"#;
        let mut map = SourceMap::default();
        let spans = map.add_file("test.smdl".to_string(), hcl.to_string());
        let err = SmdlFile::parse(hcl, &spans).expect_err("HCL should fail");
        let span = err.span.expect("parse error should include a span");

        assert_concise_parse_message(&err.message);
        assert_eq!(map.snippet(span), Some("{"));
    }

    #[test]
    fn duplicate_attribute_error_carries_span() {
        let hcl = r#"
entity "orders" {
  dimension "id" {
    type = "integer"
    expr = "id"
    expr = "order_id"
  }
}
"#;
        let mut map = SourceMap::default();
        let spans = map.add_file("test.smdl".to_string(), hcl.to_string());
        let err = SmdlFile::parse(hcl, &spans).expect_err("HCL should fail");
        let span = err.span.expect("parse error should include a span");

        assert_concise_parse_message(&err.message);
        assert_eq!(map.lookup(span.start).map(|location| location.line), Some(6));
    }

    #[test]
    fn parse_error_span_survives_multibyte_prefix() {
        let hcl = "entity \"é\" {\n  table_name = \n}\n";
        let mut map = SourceMap::default();
        let spans = map.add_file("test.smdl".to_string(), hcl.to_string());
        let err = SmdlFile::parse(hcl, &spans).expect_err("HCL should fail");
        let span = err.span.expect("parse error should include a span");

        assert_concise_parse_message(&err.message);
        assert_eq!(map.lookup(span.start).map(|location| location.line), Some(2));
        assert_eq!(map.snippet(span), Some("\n"));
    }

    #[test]
    fn parse_error_offset_span_covers_full_multibyte_character() {
        let hcl = "entity \"é\" {}";
        let mut map = SourceMap::default();
        let spans = map.add_file("test.smdl".to_string(), hcl.to_string());
        let offset = hcl.find('é').unwrap();
        let span = span_for_parse_error_offset(hcl, offset, &spans).expect("offset should resolve");

        assert_eq!(map.snippet(span), Some("é"));
    }

    #[test]
    fn unknown_attribute_is_error_with_span() {
        let hcl = r#"
            entity "orders" {
              table_name = "orders"
              unexpected = "nope"
            }
            "#;
        let (err, expected_span, map) = parse_err_with_expected_span(hcl, "unexpected");

        assert_eq!(
            err,
            SmdlSyntaxError {
                message: "Unknown attribute 'unexpected'".to_string(),
                span: Some(expected_span),
            }
        );
        assert_eq!(map.snippet(expected_span), Some("unexpected"));
    }

    #[test]
    fn duplicate_dimension_label_is_error() {
        let hcl = r#"
            entity "orders" {
              dimension "id" {
                type = "integer"
                expr = "id"
              }
              dimension "id" {
                type = "integer"
                expr = "id"
              }
            }
            "#;
        let (err, expected_span, map) = parse_err_with_nth_expected_span(hcl, "\"id\"", 2);

        assert_eq!(
            err,
            SmdlSyntaxError {
                message: "Duplicate dimension 'id'".to_string(),
                span: Some(expected_span),
            }
        );
        assert_eq!(map.snippet(expected_span), Some("\"id\""));
    }

    #[test]
    fn missing_required_attribute_uses_block_span() {
        let hcl = r#"
            entity "orders" {
              dimension "id" {
                expr = "id"
              }
            }
            "#;
        let (err, expected_span, map) = parse_err_with_expected_block_span(hcl, "dimension \"id\"");

        assert_eq!(
            err,
            SmdlSyntaxError {
                message: "Missing required attribute 'type'".to_string(),
                span: Some(expected_span),
            }
        );
        assert_eq!(
            map.snippet(expected_span),
            Some(
                r#"dimension "id" {
                expr = "id"
              }"#
            )
        );
    }

    #[test]
    fn missing_measure_expr_uses_block_span() {
        let hcl = r#"
            entity "orders" {
              measure "revenue" {
                type = "number"
              }
            }
            "#;
        let (err, expected_span, map) = parse_err_with_expected_block_span(hcl, "measure \"revenue\"");

        assert_eq!(
            err,
            SmdlSyntaxError {
                message: "measure 'orders.revenue': Missing required attribute 'expr'".to_string(),
                span: Some(expected_span),
            }
        );
        assert_eq!(
            map.snippet(expected_span),
            Some(
                r#"measure "revenue" {
                type = "number"
              }"#
            )
        );
    }

    #[test]
    fn missing_relationship_type_uses_block_span() {
        let hcl = r#"
            entity "orders" {
              relationship "customer" {
                expr = "orders.customer_id = customer.customer_id"
              }
            }
            "#;
        let (err, expected_span, map) = parse_err_with_expected_block_span(hcl, "relationship \"customer\"");

        assert_eq!(
            err,
            SmdlSyntaxError {
                message: "Missing required attribute 'type'".to_string(),
                span: Some(expected_span),
            }
        );
        assert_eq!(
            map.snippet(expected_span),
            Some(
                r#"relationship "customer" {
                expr = "orders.customer_id = customer.customer_id"
              }"#
            )
        );
    }

    #[test]
    fn missing_required_attribute_annotation_underlines_block_header() {
        let hcl = r#"
entity "orders" {
  dimension "id" {
    expr = "id"
  }
}
"#;
        let (err, expected_span, map) = parse_err_with_expected_block_span(hcl, "dimension \"id\"");

        assert_eq!(
            map.render_annotated(expected_span, &err.message),
            r#"test.smdl:3:3: Missing required attribute 'type'
    dimension "id" {
    ^^^^^^^^^^^^^^^^"#
        );
    }

    #[test]
    fn wrong_value_type_uses_value_span() {
        let hcl = r#"
            entity "orders" {
              dimension "id" {
                type = "integer"
                expr = 5
              }
            }
            "#;
        let (err, expected_span, map) = parse_err_with_expected_span(hcl, "5");

        assert_eq!(
            err,
            SmdlSyntaxError {
                message: "Attribute 'expr' must be a string".to_string(),
                span: Some(expected_span),
            }
        );
        assert_eq!(map.snippet(expected_span), Some("5"));
    }

    #[test]
    fn block_label_arity_is_error_on_ident() {
        let hcl = r#"
            entity {
            }
            "#;
        let (err, expected_span, map) = parse_err_with_expected_span(hcl, "entity");

        assert_eq!(
            err,
            SmdlSyntaxError {
                message: "entity blocks require exactly one string label".to_string(),
                span: Some(expected_span),
            }
        );
        assert_eq!(map.snippet(expected_span), Some("entity"));
    }

    #[test]
    fn iteration_order_is_document_order() {
        let file = SmdlFile::parse_standalone(
            r#"
            entity "first" {}
            entity "second" {}
            "#,
        )
        .expect("HCL should parse");

        assert_eq!(
            file.entities.keys().cloned().collect::<Vec<_>>(),
            vec!["first", "second"]
        );
    }

    #[test]
    fn minimal_inline_domain_parses() {
        let hcl = r#"
domain "emea_sales" {
  label       = "EMEA Sales"
  description = "Sales constrained to EMEA"

  entity "orders" {}

  filter "emea_only" {
    expr = "countries.region = 'EMEA'"
  }
}
"#;
        let mut map = SourceMap::default();
        let spans = map.add_file("test.smdl".to_string(), hcl.to_string());
        let file = SmdlFile::parse(hcl, &spans).expect("HCL should parse");

        let mut entities = IndexMap::new();
        entities.insert(
            "orders".to_string(),
            SmdlDomainEntity {
                entity: Spanned {
                    value: "orders".to_string(),
                    span: span_for_snippet(hcl, &spans, r#""orders""#),
                },
                field_selection: SmdlFieldSelection::All,
                def_span: span_for_block_header(hcl, &spans, r#"entity "orders""#),
            },
        );

        let mut filters = IndexMap::new();
        filters.insert(
            "emea_only".to_string(),
            SmdlDomainFilter {
                name: Spanned {
                    value: "emea_only".to_string(),
                    span: span_for_snippet(hcl, &spans, r#""emea_only""#),
                },
                expr: Spanned {
                    value: "countries.region = 'EMEA'".to_string(),
                    span: span_for_snippet(hcl, &spans, r#""countries.region = 'EMEA'""#),
                },
                unfiltered: Vec::new(),
                def_span: span_for_block_header(hcl, &spans, r#"filter "emea_only""#),
            },
        );

        let expected = SmdlDomain {
            name: Spanned {
                value: "emea_sales".to_string(),
                span: span_for_snippet(hcl, &spans, r#""emea_sales""#),
            },
            label: Some(Spanned {
                value: "EMEA Sales".to_string(),
                span: span_for_snippet(hcl, &spans, r#""EMEA Sales""#),
            }),
            description: Some(Spanned {
                value: "Sales constrained to EMEA".to_string(),
                span: span_for_snippet(hcl, &spans, r#""Sales constrained to EMEA""#),
            }),
            template: None,
            values: IndexMap::new(),
            values_span: None,
            entities,
            filters,
            def_span: span_for_block_header(hcl, &spans, r#"domain "emea_sales""#),
        };

        assert_eq!(file.domains.get("emea_sales"), Some(&expected));
    }

    #[test]
    fn domain_entity_include_exclude_and_include_empty_parse() {
        let hcl = r#"
domain "field_rules" {
  entity "orders" {
    include = ["order_id", "revenue"]
  }

  entity "customers" {
    exclude = ["internal_margin"]
  }

  entity "countries" {
    include = []
  }
}
"#;
        let (file, map) = parse_with_map(hcl);

        match &file.domains["field_rules"].entities["orders"].field_selection {
            SmdlFieldSelection::Include { fields, span } => {
                assert_eq!(
                    fields.iter().map(|field| field.value.as_str()).collect::<Vec<_>>(),
                    vec!["order_id", "revenue"]
                );
                assert_eq!(map.snippet(*span), Some(r#"["order_id", "revenue"]"#));
                assert_eq!(map.snippet(fields[0].span), Some(r#""order_id""#));
            }
            other => panic!("expected include selection, got {other:?}"),
        }

        match &file.domains["field_rules"].entities["customers"].field_selection {
            SmdlFieldSelection::Exclude { fields, span } => {
                assert_eq!(
                    fields.iter().map(|field| field.value.as_str()).collect::<Vec<_>>(),
                    vec!["internal_margin"]
                );
                assert_eq!(map.snippet(*span), Some(r#"["internal_margin"]"#));
            }
            other => panic!("expected exclude selection, got {other:?}"),
        }

        match &file.domains["field_rules"].entities["countries"].field_selection {
            SmdlFieldSelection::Include { fields, span } => {
                assert!(fields.is_empty());
                assert_eq!(map.snippet(*span), Some("[]"));
            }
            other => panic!("expected include-empty selection, got {other:?}"),
        }
    }

    #[test]
    fn domain_filter_unfiltered_parses() {
        let hcl = r#"
domain "emea_sales" {
  entity "orders" {}

  filter "emea_only" {
    expr       = "countries.region = 'EMEA'"
    unfiltered = ["dates", "products"]
  }
}
"#;
        let (file, map) = parse_with_map(hcl);
        let filter = &file.domains["emea_sales"].filters["emea_only"];

        assert_eq!(
            filter
                .unfiltered
                .iter()
                .map(|entity| entity.value.as_str())
                .collect::<Vec<_>>(),
            vec!["dates", "products"]
        );
        assert_eq!(map.snippet(filter.unfiltered[0].span), Some(r#""dates""#));
    }

    #[test]
    fn domain_filter_unfiltered_defaults_to_empty() {
        let hcl = r#"
domain "emea_sales" {
  entity "orders" {}

  filter "emea_only" {
    expr = "countries.region = 'EMEA'"
  }
}
"#;
        let (file, _) = parse_with_map(hcl);

        assert!(file.domains["emea_sales"].filters["emea_only"].unfiltered.is_empty());
    }

    #[test]
    fn domain_filter_unfiltered_rejects_a_bare_string() {
        let hcl = r#"
domain "emea_sales" {
  entity "orders" {}

  filter "emea_only" {
    expr       = "countries.region = 'EMEA'"
    unfiltered = "dates"
  }
}
"#;
        let mut map = SourceMap::default();
        let spans = map.add_file("test.smdl".to_string(), hcl.to_string());
        let error = SmdlFile::parse(hcl, &spans).expect_err("a bare string is not a list");

        assert_eq!(error.message, "Attribute 'unfiltered' must be an array of strings");
    }

    #[test]
    fn domain_template_definition_parses() {
        let hcl = r#"
domain_template "regional_sales" {
  parameter "region" {
    type = "text"
  }

  entity "orders" {}
  entity "countries" { include = [] }

  filter "region_only" {
    expr = "countries.region = ${region}"
  }
}
"#;
        let (file, map) = parse_with_map(hcl);
        let template = &file.domain_templates["regional_sales"];
        let parameter = &template.parameters["region"];
        let filter = &template.filters["region_only"];

        assert_eq!(template.name.value, "regional_sales");
        assert_eq!(parameter.name.value, "region");
        assert_eq!(parameter.value_type.value, "text");
        assert_eq!(template.entities["orders"].entity.value, "orders");
        assert_eq!(filter.expr.value, "countries.region = ${region}");
        assert_eq!(map.snippet(template.name.span), Some(r#""regional_sales""#));
        assert_eq!(map.snippet(parameter.name.span), Some(r#""region""#));
        assert_eq!(map.snippet(parameter.value_type.span), Some(r#""text""#));
    }

    #[test]
    fn domain_template_filter_preserves_non_identifier_interpolation() {
        let hcl = r#"
domain_template "computed_sales" {
  filter "computed_region" {
    expr = "countries.region = ${1 + 1}"
  }
}
"#;
        let (file, _) = parse_with_map(hcl);
        let filter = &file.domain_templates["computed_sales"].filters["computed_region"];

        assert_eq!(filter.expr.value, "countries.region = ${1 + 1}");
    }

    #[test]
    fn domain_template_filter_decodes_escaped_quotes_and_preserves_interpolation() {
        let hcl = r#"
domain_template "regional_sales" {
  filter "quoted_region" {
    expr = "countries.name = \"EMEA\" AND countries.region = ${region}"
  }
}
"#;
        let (file, map) = parse_with_map(hcl);
        let filter = &file.domain_templates["regional_sales"].filters["quoted_region"];

        assert_eq!(
            filter.expr.value,
            "countries.name = \"EMEA\" AND countries.region = ${region}"
        );
        assert_eq!(
            map.snippet(filter.expr.span),
            Some(r#""countries.name = \"EMEA\" AND countries.region = ${region}""#)
        );
    }

    #[test]
    fn template_instance_values_parse() {
        let hcl = r#"
domain "emea_sales" {
  template = "regional_sales"

  values = {
    region = "EMEA"
    limit = 10
    active = true
  }
}
"#;
        let (file, map) = parse_with_map(hcl);
        let domain = &file.domains["emea_sales"];

        assert_eq!(
            domain.template.as_ref().map(|template| template.value.as_str()),
            Some("regional_sales")
        );
        assert_eq!(
            domain.values["region"].value.value,
            SmdlDomainTemplateValueLiteral::Text("EMEA".to_string())
        );
        assert_eq!(
            domain.values["limit"].value.value,
            SmdlDomainTemplateValueLiteral::Number("10".to_string())
        );
        assert_eq!(
            domain.values["active"].value.value,
            SmdlDomainTemplateValueLiteral::Bool(true)
        );
        assert_eq!(map.snippet(domain.values["region"].parameter.span), Some("region"));
        assert_eq!(map.snippet(domain.values["region"].value.span), Some(r#""EMEA""#));
        assert_eq!(map.snippet(domain.values["limit"].value.span), Some("10"));
        assert_eq!(map.snippet(domain.values["active"].value.span), Some("true"));
    }

    #[test]
    fn template_instance_negative_number_values_parse() {
        let hcl = r#"
domain "discounted_sales" {
  template = "regional_sales"

  values = {
    threshold = -10
    discount = -0.125
  }
}
"#;
        let (file, map) = parse_with_map(hcl);
        let domain = &file.domains["discounted_sales"];

        assert_eq!(
            domain.values["threshold"].value.value,
            SmdlDomainTemplateValueLiteral::Number("-10".to_string())
        );
        assert_eq!(
            domain.values["discount"].value.value,
            SmdlDomainTemplateValueLiteral::Number("-0.125".to_string())
        );
        assert_eq!(map.snippet(domain.values["threshold"].value.span), Some("-10"));
        assert_eq!(map.snippet(domain.values["discount"].value.span), Some("-0.125"));
    }

    #[test]
    fn domain_entity_cannot_mix_include_and_exclude() {
        let hcl = r#"
domain "bad" {
  entity "orders" {
    include = ["order_id"]
    exclude = ["revenue"]
  }
}
"#;
        let (err, expected_span, map) = parse_err_with_expected_span(hcl, r#"["revenue"]"#);

        assert_eq!(
            err,
            SmdlSyntaxError {
                message: "Domain entity cannot define both 'include' and 'exclude'".to_string(),
                span: Some(expected_span),
            }
        );
        assert_eq!(map.snippet(expected_span), Some(r#"["revenue"]"#));
    }

    #[test]
    fn templated_domain_with_entity_and_filter_blocks_is_parseable() {
        let file = SmdlFile::parse_standalone(
            r#"
domain "emea_sales" {
  template = "regional_sales"

  values = {
    region = "EMEA"
  }

  entity "orders" {
    exclude = ["margin"]
  }

  filter "large_orders" {
    expr = "orders.amount > 1000"
  }
}
"#,
        )
        .expect("parser accepts this shape; provider validation rejects it later");

        let domain = &file.domains["emea_sales"];
        assert_eq!(
            domain.template.as_ref().map(|template| template.value.as_str()),
            Some("regional_sales")
        );
        assert!(domain.entities.contains_key("orders"));
        assert!(domain.filters.contains_key("large_orders"));
    }

    #[test]
    fn golden_spans_round_trip_raw_source_text() {
        let hcl = r#"
entity "orders" {
  table_name = "orders"
  primary_key = ["order_id"]
  synonyms = ["sales"]

  dimension "order_id" {
    type = "integer"
    expr = "order_id"
  }

  measure "revenue" {
    type = "number"
    expr = "amount"
    aggregation_type = "sum"
    filter = "amount > 0"
  }

  relationship "to_customer" {
    type = "many-to-one"
    expr = "orders.customer_id = customer.customer_id"
  }
}
"#;
        let (file, map) = parse_with_map(hcl);
        let entity = &file.entities["orders"];
        let dim = &entity.dimensions["order_id"];
        let measure = &entity.measures["revenue"];
        let relationship = &entity.relationships["to_customer"];

        let cases = [
            (
                "entity def",
                entity.def_span,
                r#"entity "orders" {
  table_name = "orders"
  primary_key = ["order_id"]
  synonyms = ["sales"]

  dimension "order_id" {
    type = "integer"
    expr = "order_id"
  }

  measure "revenue" {
    type = "number"
    expr = "amount"
    aggregation_type = "sum"
    filter = "amount > 0"
  }

  relationship "to_customer" {
    type = "many-to-one"
    expr = "orders.customer_id = customer.customer_id"
  }
}"#,
            ),
            (
                "entity table_name",
                entity.table_name.as_ref().unwrap().span,
                r#""orders""#,
            ),
            ("entity primary_key[0]", entity.primary_key[0].span, r#""order_id""#),
            ("entity synonyms[0]", entity.synonyms[0].span, r#""sales""#),
            (
                "dimension def",
                dim.def_span,
                r#"dimension "order_id" {
    type = "integer"
    expr = "order_id"
  }"#,
            ),
            ("dimension type", dim.data_type.span, r#""integer""#),
            ("dimension expr", dim.expr.span, r#""order_id""#),
            (
                "measure def",
                measure.def_span,
                r#"measure "revenue" {
    type = "number"
    expr = "amount"
    aggregation_type = "sum"
    filter = "amount > 0"
  }"#,
            ),
            ("measure expr", measure.expr.span, r#""amount""#),
            (
                "measure aggregation_type",
                measure.aggregation_type.as_ref().unwrap().span,
                r#""sum""#,
            ),
            (
                "measure filter",
                measure.filter.as_ref().unwrap().span,
                r#""amount > 0""#,
            ),
            (
                "relationship def",
                relationship.def_span,
                r#"relationship "to_customer" {
    type = "many-to-one"
    expr = "orders.customer_id = customer.customer_id"
  }"#,
            ),
            (
                "relationship expr",
                relationship.expr.span,
                r#""orders.customer_id = customer.customer_id""#,
            ),
        ];

        for (label, span, expected) in cases {
            assert_eq!(map.snippet(span), Some(expected), "{label}");
        }
    }

    #[test]
    fn schema_name_parses_alongside_table_name() {
        let entity = parse_entity(
            r#"
            entity "orders" {
              schema_name = "sales"
              table_name  = "orders"

              dimension "id" {
                type = "integer"
                expr = "id"
              }
            }
            "#,
        );

        assert_eq!(entity.schema_name.as_ref().map(|s| s.value.as_str()), Some("sales"));
        assert_eq!(entity.table_name.as_ref().map(|s| s.value.as_str()), Some("orders"));
    }

    #[test]
    fn schema_name_defaults_to_none_when_absent() {
        let entity = parse_entity(
            r#"
            entity "orders" {
              table_name = "orders"

              dimension "id" {
                type = "integer"
                expr = "id"
              }
            }
            "#,
        );

        assert_eq!(entity.schema_name, None);
        assert_eq!(entity.table_name.as_ref().map(|s| s.value.as_str()), Some("orders"));
    }

    #[test]
    fn dotted_table_name_is_preserved_verbatim() {
        // Regression guard: we do not split a dotted table_name into
        // schema + table. It stays a single verbatim string.
        let entity = parse_entity(
            r#"
            entity "orders" {
              table_name = "sales.orders"

              dimension "id" {
                type = "integer"
                expr = "id"
              }
            }
            "#,
        );

        assert_eq!(entity.schema_name, None);
        assert_eq!(
            entity.table_name.as_ref().map(|s| s.value.as_str()),
            Some("sales.orders")
        );
    }

    #[test]
    fn synonyms_parse_on_entity_dimension_and_measure() {
        let entity = parse_entity(
            r#"
            entity "orders" {
              table_name = "orders"
              synonyms   = ["sales", "transactions"]

              dimension "region" {
                type     = "text"
                expr     = "region"
                synonyms = ["geography", "territory"]
              }

              measure "aov" {
                type             = "number"
                expr             = "amount"
                aggregation_type = "avg"
                synonyms         = ["AOV", "average basket size"]
              }
            }
            "#,
        );

        assert_eq!(
            values(&entity.synonyms),
            vec!["sales".to_string(), "transactions".to_string()]
        );
        assert_eq!(
            values(&entity.dimensions["region"].synonyms),
            vec!["geography".to_string(), "territory".to_string()]
        );
        assert_eq!(
            values(&entity.measures["aov"].synonyms),
            vec!["AOV".to_string(), "average basket size".to_string()]
        );
    }

    #[test]
    fn synonyms_default_to_empty_when_absent() {
        let entity = parse_entity(
            r#"
            entity "orders" {
              table_name = "orders"

              dimension "id" {
                type = "integer"
                expr = "id"
              }

              measure "revenue" {
                type             = "number"
                expr             = "amount"
                aggregation_type = "sum"
              }
            }
            "#,
        );

        assert!(entity.synonyms.is_empty());
        assert!(entity.dimensions["id"].synonyms.is_empty());
        assert!(entity.measures["revenue"].synonyms.is_empty());
    }

    fn values(values: &[Spanned<String>]) -> Vec<String> {
        values.iter().map(|value| value.value.clone()).collect()
    }

    // ---------------------------------------------------------------------
    // tenancy
    // ---------------------------------------------------------------------

    #[test]
    fn parses_tenancy_row_filter_policy() {
        let file = SmdlFile::parse_standalone(
            r#"
tenancy {
  row_filter {
    field = "tenant_id"

    shared_entities = ["dim_date", "dim_currency"]

    entity "customers" {
      field = "account_id"
    }
  }
}
"#,
        )
        .expect("tenancy policy should parse");

        assert_eq!(file.tenancy.len(), 1, "one tenancy block");
        let tenancy = file.tenancy.into_iter().next().expect("tenancy block captured");
        let row_filter = tenancy.row_filter.expect("row_filter captured");
        assert_eq!(row_filter.field.as_ref().map(|f| f.value.as_str()), Some("tenant_id"));
        assert_eq!(
            row_filter
                .shared_entities
                .iter()
                .map(|e| e.value.as_str())
                .collect::<Vec<_>>(),
            vec!["dim_date", "dim_currency"]
        );
        assert_eq!(
            row_filter
                .entities
                .get("customers")
                .and_then(|e| e.field.as_ref())
                .map(|f| f.value.as_str()),
            Some("account_id")
        );
    }

    #[test]
    fn tenancy_is_optional() {
        let file = SmdlFile::parse_standalone("entity \"orders\" { table_name = \"orders\" }")
            .expect("model without tenancy should parse");
        assert!(file.tenancy.is_empty());
    }

    /// The parser records what was written; "one policy per layer" is a layer
    /// rule, and only the provider sees every file of a layer.
    #[test]
    fn records_every_tenancy_block_for_the_provider_to_judge() {
        let file = SmdlFile::parse_standalone(
            r#"
tenancy {
  row_filter {
    field = "tenant_id"
  }
}

tenancy {
  row_filter {
    field = "other_id"
  }
}
"#,
        )
        .expect("the parser records both blocks");
        assert_eq!(file.tenancy.len(), 2);
    }

    #[test]
    fn rejects_duplicate_row_filter_blocks() {
        let err = SmdlFile::parse_standalone(
            r#"
tenancy {
  row_filter {
    field = "tenant_id"
  }
  row_filter {
    field = "other_id"
  }
}
"#,
        )
        .expect_err("a second row_filter block is an error");
        assert!(err.to_string().contains("Duplicate row_filter"), "got: {err}");
    }

    /// Authors following the published design will write these. They must be
    /// rejected by name so the message says "not yet", not "unknown".
    #[test]
    fn rejects_syntax_reserved_for_later_versions_by_name() {
        let cases = [
            (
                "tenancy {\n  routing {\n    schema = \"$tenant.schema\"\n  }\n}\n",
                "routing",
            ),
            (
                "tenancy {\n  required = true\n  row_filter {\n    field = \"tenant_id\"\n  }\n}\n",
                "required",
            ),
            (
                "tenancy {\n  row_filter {\n    entity \"events\" {\n      expr = \"events.org_id = $tenant.key\"\n    }\n  }\n}\n",
                "expr",
            ),
        ];

        for (hcl, needle) in cases {
            let err = SmdlFile::parse_standalone(hcl).expect_err("reserved syntax must be rejected");
            let message = err.to_string();
            assert!(
                message.contains(needle),
                "message should name '{needle}', got: {message}"
            );
            assert!(
                !message.contains("Unknown"),
                "'{needle}' must not be reported as unknown syntax, got: {message}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_tenancy_entity_overrides() {
        let err = SmdlFile::parse_standalone(
            r#"
tenancy {
  row_filter {
    field = "tenant_id"
    entity "customers" {
      field = "account_id"
    }
    entity "customers" {
      field = "other_id"
    }
  }
}
"#,
        )
        .expect_err("a repeated entity override is an error");
        assert!(err.to_string().contains("Duplicate"), "got: {err}");
    }
}
