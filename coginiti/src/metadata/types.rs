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

use super::span::{SourceMap, Span};
use crate::context::GRANTED_DOMAINS_EVERY_DOMAIN;
use crate::error::{Result, SemanticError};
use crate::metadata::{PathResolution, RelationshipGraph, RelationshipTraversal};
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

// =============================================================================
// Metadata
// =============================================================================

/// Default catalog name registered with DataFusion when no catalog name is
/// supplied via metadata. The semantic layer ships a single catalog and this
/// is the name FlightSQL clients (and downstream ODBC/JDBC clients) discover.
pub const DEFAULT_CATALOG_NAME: &str = "coginiti";

/// Schema name of the ungoverned model inside the default catalog. Every domain
/// is registered beside it as a sibling schema, so this name is reserved: no
/// domain may take it.
pub const DEFAULT_SCHEMA_NAME: &str = "main";

/// Represents the semantic model of a data domain, including entities and their relationships.
///
/// The `Metadata` struct is the central component of the semantic layer, containing all
/// entity definitions and a graph representation of their relationships.
#[derive(Debug, Clone)]
pub struct Metadata {
    pub version: String,
    pub catalog_name: String,
    pub catalog_label: String,
    pub schema: String,
    pub platform: String,

    pub entities: Vec<Entity>,
    pub domains: Vec<DomainDefinition>,
    pub domain_templates: Vec<DomainTemplateDefinition>,
    pub relationship_graph: RelationshipGraph,
    /// Authored tenancy policy, if this layer declares one. Presence means every
    /// query must run inside an authorized tenant context; absence means the
    /// layer has no tenancy at all.
    pub tenancy: Option<TenancyDefinition>,
    pub connection_parameters: Vec<ConnectionParameterDefinition>,
    pub source_map: Arc<SourceMap>,
}

impl Metadata {
    pub fn new(
        version: &str,
        catalog_name: &str,
        catalog_label: &str,
        schema: &str,
        platform: &str,
        entities: Vec<Entity>,
        domains: Vec<DomainDefinition>,
        domain_templates: Vec<DomainTemplateDefinition>,
        source_map: Arc<SourceMap>,
    ) -> Self {
        let relationship_graph = RelationshipGraph::build(&entities);
        Metadata {
            version: version.into(),
            catalog_name: catalog_name.into(),
            catalog_label: catalog_label.into(),
            schema: schema.into(),
            entities,
            domains,
            domain_templates,
            relationship_graph,
            platform: platform.to_string(),
            tenancy: None,
            connection_parameters: Vec::new(),
            source_map,
        }
    }

    /// Attach an authored tenancy policy. Kept out of `new` so the many callers
    /// that have no tenancy stay unchanged; absence is the normal case.
    pub fn with_tenancy(mut self, tenancy: Option<TenancyDefinition>) -> Self {
        self.tenancy = tenancy;
        self
    }

    pub fn with_connection_parameters(mut self, connection_parameters: Vec<ConnectionParameterDefinition>) -> Self {
        self.connection_parameters = connection_parameters;
        self
    }

    pub fn find_connection_parameter(&self, name: &str) -> Option<&ConnectionParameterDefinition> {
        self.connection_parameters
            .iter()
            .find(|parameter| parameter.name == name)
    }

    /// Find an entity by name
    pub fn find_entity(&self, entity_name: &str) -> Option<&Entity> {
        self.entities.iter().find(|e| e.name == entity_name)
    }

    /// Find a dimension within an entity
    pub fn find_dimension(&self, entity_name: &str, field_name: &str) -> Option<&Dimension> {
        self.find_entity(entity_name)
            .and_then(|entity| entity.dimensions.iter().find(|d| d.name == field_name))
    }

    /// Find a measure within an entity
    pub fn find_measure(&self, entity_name: &str, field_name: &str) -> Option<&Measure> {
        self.find_entity(entity_name)
            .and_then(|entity| entity.find_measure(field_name))
    }

    /// Get physical expression for a field (dimension or measure)
    ///
    /// Returns (physical_expression, data_type) for the given entity.field
    pub fn get_physical_field(&self, entity_name: &str, field_name: &str) -> Option<(&str, DataType)> {
        let entity = self.find_entity(entity_name)?;

        // Check dimensions first
        if let Some(dim) = entity.dimensions.iter().find(|d| d.name == field_name) {
            return Some((dim.expr.as_str(), dim.data_type));
        }

        // Check measures
        if let Some(measure) = entity.measures.iter().find(|m| m.name == field_name) {
            return Some((measure.expr.as_str(), measure.data_type));
        }

        None
    }

    /// Computes join paths from the root entity to a list of other entities.
    ///
    /// For each target entity, finds the shortest path from the root entity,
    /// which will be used to generate JOIN clauses in the SQL.
    ///
    /// # Arguments
    ///
    /// * `root` - Name of the root entity
    /// * `others` - Names of other entities that need to be joined
    ///
    /// # Returns
    ///
    /// A vector of entity paths, where each path is a vector of entity names
    /// starting with the root and ending with the target entity.
    pub fn join_paths(&self, root: &str, others: &[String]) -> Vec<Vec<String>> {
        others.iter().filter_map(|e| self.find_path(root, e)).collect()
    }

    /// Verify all required entities exist in the metadata
    pub fn verify_entities(&self, entities: &HashSet<String>) -> Result<()> {
        for entity in entities {
            if !self.entities.iter().any(|e| e.name == *entity) {
                return Err(SemanticError::EntityNotFound(entity.clone()));
            }
        }
        Ok(())
    }

    /// Verify that a field exists in an entity
    pub fn verify_field(&self, entity_name: &str, field_name: &str) -> Result<()> {
        if let Some(entity) = self.entities.iter().find(|e| e.name == entity_name) {
            let dimension_exists = entity.dimensions.iter().any(|d| d.name == field_name);
            let measure_exists = entity.measures.iter().any(|m| m.name == field_name);

            if !dimension_exists && !measure_exists {
                return Err(SemanticError::FieldNotFound {
                    entity: entity_name.to_string(),
                    field: field_name.to_string(),
                });
            }
            Ok(())
        } else {
            Err(SemanticError::EntityNotFound(entity_name.to_string()))
        }
    }

    /// Finds a path from one entity to another using breadth-first search.
    ///
    /// # Implementation Note
    ///
    /// BFS is used rather than DFS because it guarantees finding the shortest path,
    /// which is desirable for SQL generation to minimize the number of joins.
    pub fn find_path(&self, from: &str, to: &str) -> Option<Vec<String>> {
        match self
            .relationship_graph
            .resolve_path(from, to, RelationshipTraversal::Declared)
        {
            PathResolution::Unique(path) => Some(path.entities(from)),
            PathResolution::Ambiguous(paths) => paths.into_iter().next().map(|path| path.entities(from)),
            PathResolution::Missing => None,
        }
    }

    /// Finds every shortest entity path from `from` to `to`.
    ///
    /// Used to detect ambiguous relationship topologies: when two or more
    /// node-distinct paths of equal minimum length connect a source and a
    /// target, the semantic layer must refuse to silently pick one because
    /// the choice would depend on relationship declaration order.
    ///
    /// Returns the empty vector when no path exists. For `from == to`
    /// returns a single one-element path, mirroring `find_path`. Paths are
    /// deduplicated by node sequence — two parallel relationships between
    /// the same pair of entities collapse to one path here, matching the
    /// downstream resolver which keys joins on entity names.
    pub fn find_all_shortest_paths(&self, from: &str, to: &str) -> Vec<Vec<String>> {
        match self
            .relationship_graph
            .resolve_path(from, to, RelationshipTraversal::Declared)
        {
            PathResolution::Missing => Vec::new(),
            PathResolution::Unique(path) => vec![path.entities(from)],
            PathResolution::Ambiguous(paths) => paths
                .into_iter()
                .map(|path| path.entities(from))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        }
    }
}

// =============================================================================
// Domains
// =============================================================================

/// Authored domain definition from SMDL.
///
/// This is intentionally only the authored shape. Resolved visibility,
/// predicate coverage, and compiled predicates belong to scope resolution.
/// One tenant, authorized for one request.
///
/// This is the *derived* half of tenancy: the policy says how isolation is
/// applied, the binding says which tenant applies. It is produced by Team (or,
/// in tests, an in-process authorizer) and is the only tenant information the
/// compiler will use — the tenant name a client asked for never reaches it.
///
/// `key` is carried as text and coerced to the declared type of whichever
/// dimension it filters, so one tenant can meet an `integer` column on one
/// entity and a `text` column on another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantBinding {
    /// The tenant's human identifier, as it appears in a connection string.
    pub name: String,
    /// The value stored in the warehouse that marks rows as this tenant's.
    pub key: String,
}

impl TenantBinding {
    pub fn new(name: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            key: key.into(),
        }
    }
}

/// The domains one caller may query on one layer, authorized for one request.
///
/// A domain controls the semantic surface and a tenant controls the data
/// boundary, so the two compose: this decides which schemas exist for the
/// caller, and the tenant filter decides which rows come back inside them.
///
/// One set of names rather than a list beside a full-model flag. The ungoverned
/// model is reached under the reserved name `main`, which is a domain here like
/// any other: it is a schema a query qualifies with, and the fact that it
/// contains every other domain's rows unfiltered is the model's design rather
/// than this type's concern.
///
/// [`GRANTED_DOMAINS_EVERY_DOMAIN`] is the one name that is not a schema. It
/// grants whatever the layer declares, including domains declared after the grant
/// was written, which is what the full-model flag used to mean. Ask
/// [`GrantedDomains::grants`] rather than reading `domains`, or that rule gets
/// re-derived and eventually gets it wrong.
///
/// Produced by Team and carried per request. Nothing here is part of `Metadata`:
/// the SMDL is the same for every caller, this is not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantedDomains {
    domains: BTreeSet<String>,
}

impl GrantedDomains {
    /// Every domain the layer declares: a caller on a layer nobody has
    /// restricted, or an administrator. Also what a layer with no access control
    /// answers.
    pub fn everything() -> Self {
        Self {
            domains: BTreeSet::from([GRANTED_DOMAINS_EVERY_DOMAIN.to_string()]),
        }
    }

    /// No schema at all: a caller on a restricted layer holding no grant.
    pub fn nothing() -> Self {
        Self {
            domains: BTreeSet::new(),
        }
    }

    pub fn of_domains(domains: impl IntoIterator<Item = String>) -> Self {
        Self {
            domains: domains.into_iter().collect(),
        }
    }

    /// Whether this caller may query the named schema.
    ///
    /// Uniform across the ungoverned model and the domains over it: both are
    /// named, and [`GRANTED_DOMAINS_EVERY_DOMAIN`] carries every one of them.
    pub fn grants(&self, schema: &str) -> bool {
        self.domains.contains(GRANTED_DOMAINS_EVERY_DOMAIN) || self.domains.contains(schema)
    }

    /// Whether this caller may query anything at all.
    pub fn grants_anything(&self) -> bool {
        !self.domains.is_empty()
    }

    pub fn domains(&self) -> &BTreeSet<String> {
        &self.domains
    }
}

/// Authored tenancy policy. It never names tenants — only how tenant isolation
/// is applied. Tenants themselves are supplied at runtime by Team.
#[derive(Debug, Clone, PartialEq)]
pub struct TenancyDefinition {
    pub row_filter: TenantRowFilterDefinition,
    pub spans: TenancySpans,
}

/// Row-filter isolation: which declared dimension marks tenant ownership, which
/// entities are exempt, and which name that dimension differently.
#[derive(Debug, Clone, PartialEq)]
pub struct TenantRowFilterDefinition {
    /// Dimension name used on every tenant-owned entity unless overridden.
    pub default_field: String,
    /// Entities holding reference data common to every tenant. Never filtered.
    pub shared_entities: Vec<String>,
    /// Entities whose ownership column differs from the default.
    pub entity_overrides: Vec<TenantEntityOverride>,
    pub spans: TenantRowFilterSpans,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TenantEntityOverride {
    pub entity: String,
    pub field: String,
    pub spans: TenantEntityOverrideSpans,
}

/// Which entities a tenancy policy filters, and on which field, versus which it
/// exempts. Produced at load time so the classification is reviewable without
/// reading every entity.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TenantEntityClassification {
    /// `(entity, field)` for every entity that will receive a tenant filter.
    pub filtered: Vec<(String, String)>,
    /// Entities exempted as shared reference data.
    pub shared: Vec<String>,
}

impl TenancyDefinition {
    /// Classify every entity as tenant-filtered or shared.
    ///
    /// Exemption is always explicit: an entity is shared only if the policy
    /// says so, so an unclassified tenant-owned table cannot look safe.
    pub fn classify_entities(&self, entities: &[Entity]) -> TenantEntityClassification {
        let mut classification = TenantEntityClassification::default();

        for entity in entities {
            if self.row_filter.shared_entities.iter().any(|e| e == &entity.name) {
                classification.shared.push(entity.name.clone());
                continue;
            }
            classification
                .filtered
                .push((entity.name.clone(), self.row_filter.field_for(&entity.name).to_string()));
        }

        classification
    }
}

impl TenantRowFilterDefinition {
    /// The ownership field for an entity: its override if it has one, otherwise
    /// the policy default.
    pub fn field_for(&self, entity: &str) -> &str {
        self.entity_overrides
            .iter()
            .find(|o| o.entity == entity)
            .map(|o| o.field.as_str())
            .unwrap_or(self.default_field.as_str())
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct TenancySpans {
    pub def: Option<Span>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct TenantRowFilterSpans {
    pub def: Option<Span>,
    pub field: Option<Span>,
    pub shared_entities: Option<Span>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct TenantEntityOverrideSpans {
    pub def: Option<Span>,
    pub entity: Option<Span>,
    pub field: Option<Span>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DomainDefinition {
    pub name: String,
    pub label: Option<String>,
    pub description: Option<String>,
    pub source: DomainSource,
    pub spans: DomainSpans,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DomainSource {
    Inline {
        entities: Vec<DomainEntityRule>,
        filters: Vec<DomainFilterDefinition>,
    },
    TemplateInstance {
        template: String,
        values: Vec<DomainTemplateValue>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct DomainTemplateDefinition {
    pub name: String,
    pub parameters: Vec<DomainTemplateParameter>,
    pub entities: Vec<DomainEntityRule>,
    pub filters: Vec<DomainFilterDefinition>,
    pub spans: DomainTemplateSpans,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DomainTemplateParameter {
    pub name: String,
    pub value_type: ParameterValueType,
    pub spans: DomainTemplateParameterSpans,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParameterValueType {
    Text,
    Number,
    Bool,
}

impl ParameterValueType {
    pub const ALL: [ParameterValueType; 3] = [Self::Text, Self::Number, Self::Bool];

    pub fn parse(value_type: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|candidate| candidate.name() == value_type)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Number => "number",
            Self::Bool => "bool",
        }
    }

    pub fn allowed_names() -> String {
        Self::ALL
            .iter()
            .map(|value_type| format!("'{}'", value_type.name()))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl std::fmt::Display for ParameterValueType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionParameterDefinition {
    pub name: String,
    pub value_type: ParameterValueType,
    pub spans: ConnectionParameterSpans,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ConnectionParameterSpans {
    pub def: Option<Span>,
    pub name: Option<Span>,
    pub value_type: Option<Span>,
}

impl ConnectionParameterSpans {
    pub fn definition_span(&self) -> Option<Span> {
        self.def
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DomainTemplateValue {
    pub parameter: String,
    pub value: DomainTemplateValueLiteral,
    pub spans: DomainTemplateValueSpans,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DomainTemplateValueLiteral {
    Text(String),
    Number(String),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq)]
pub struct DomainEntityRule {
    pub entity: String,
    pub fields: FieldSelection,
    pub spans: DomainEntityRuleSpans,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldSelection {
    All,
    Include(Vec<String>),
    Exclude(Vec<String>),
}

impl Default for FieldSelection {
    fn default() -> Self {
        Self::All
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DomainFilterDefinition {
    pub name: String,
    pub expr: String,
    /// Entities this filter deliberately does not apply to, named by the domain's author.
    ///
    /// A filter is mandatory everywhere else: an entity it cannot reach refuses the domain unless it is
    /// named here. Naming is the whole point - which entities go unfiltered is a policy decision, and
    /// deriving it from the shape of the model would let a relationship added elsewhere widen a domain
    /// without anyone editing it.
    pub unfiltered: Vec<String>,
    pub spans: DomainFilterSpans,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DomainSpans {
    pub def: Option<Span>,
    pub label: Option<Span>,
    pub description: Option<Span>,
    pub template: Option<Span>,
    pub values: Option<Span>,
}

impl DomainSpans {
    pub fn definition_span(&self) -> Option<Span> {
        self.def
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DomainTemplateSpans {
    pub def: Option<Span>,
}

impl DomainTemplateSpans {
    pub fn definition_span(&self) -> Option<Span> {
        self.def
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DomainTemplateParameterSpans {
    pub def: Option<Span>,
    pub value_type: Option<Span>,
}

impl DomainTemplateParameterSpans {
    pub fn definition_span(&self) -> Option<Span> {
        self.def
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DomainTemplateValueSpans {
    pub parameter: Option<Span>,
    pub value: Option<Span>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DomainEntityRuleSpans {
    pub def: Option<Span>,
    pub field_selection: FieldSelectionSpans,
}

impl DomainEntityRuleSpans {
    pub fn definition_span(&self) -> Option<Span> {
        self.def
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct FieldSelectionSpans {
    pub selection: Option<Span>,
    pub fields: Vec<Span>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DomainFilterSpans {
    pub def: Option<Span>,
    pub expr: Option<Span>,
    pub unfiltered: Vec<Span>,
}

impl DomainFilterSpans {
    pub fn definition_span(&self) -> Option<Span> {
        self.def
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct EntitySpans {
    pub def: Option<Span>,
    pub schema_name: Option<Span>,
    pub table_name: Option<Span>,
    pub query: Option<Span>,
    pub csl_package: Option<Span>,
    pub csl_block: Option<Span>,
    pub label: Option<Span>,
    pub description: Option<Span>,
    pub synonyms: Vec<Span>,
    pub primary_key: Vec<Span>,
    pub time_dimension: Option<Span>,
}

impl EntitySpans {
    pub fn definition_span(&self) -> Option<Span> {
        self.def
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DimensionSpans {
    pub def: Option<Span>,
    pub label: Option<Span>,
    pub data_type: Option<Span>,
    pub expr: Option<Span>,
    pub description: Option<Span>,
    pub synonyms: Vec<Span>,
    pub hidden: Option<Span>,
}

impl DimensionSpans {
    pub fn definition_span(&self) -> Option<Span> {
        self.def
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct MeasureSpans {
    pub def: Option<Span>,
    pub label: Option<Span>,
    pub data_type: Option<Span>,
    pub expr: Option<Span>,
    pub aggregation_type: Option<Span>,
    pub description: Option<Span>,
    pub synonyms: Vec<Span>,
    pub hidden: Option<Span>,
    pub filter: Option<Span>,
    pub window: Option<Span>,
    pub grain_to_date: Option<Span>,
    pub time_dimension: Option<Span>,
    pub non_additive: Option<NonAdditiveSpans>,
}

/// Source locations inside a measure's `non_additive` block.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NonAdditiveSpans {
    pub def: Option<Span>,
    pub dimension: Option<Span>,
    pub window_choice: Option<Span>,
    pub window_groupings: Vec<Span>,
}

impl MeasureSpans {
    pub fn definition_span(&self) -> Option<Span> {
        self.def
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RelationshipSpans {
    pub def: Option<Span>,
    pub label: Option<Span>,
    pub join_type: Option<Span>,
    pub expr: Option<Span>,
    pub description: Option<Span>,
}

impl RelationshipSpans {
    pub fn definition_span(&self) -> Option<Span> {
        self.def
    }
}

/// The physical backing of an entity: what the compiler scans when the
/// entity appears in a query.
///
/// Modeled as a sum type so per-kind fields live inside their variant —
/// `schema_name` exists only for tables, a query entity carries only its
/// SQL — and invalid combinations are unrepresentable. Future source kinds
/// (e.g. API-backed or non-relational bindings) become new variants here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntitySource {
    /// A physical table, optionally schema-qualified.
    ///
    /// When `schema_name` is present, codegen emits a quoted, per-dialect
    /// two-part identifier; when absent, `table_name` is emitted verbatim
    /// as a single identifier (dotted strings included, never split).
    Table {
        schema_name: Option<String>,
        table_name: String,
    },
    /// A SQL query whose result set backs the entity.
    Query(String),
    /// A CSL block reference, backed by the table or view the block
    /// publishes.
    ///
    /// The variant carries the authored pair through its whole lifecycle:
    /// parsing produces it unresolved, and the model build stores the host's
    /// outcome in `resolution`. A resolved entity scans its target like a
    /// table entity; a rejected or never-resolved one fails at plan time.
    CslBlock {
        /// Package path with CSL `#+import` semantics.
        package: String,
        /// Public block name within the package.
        block: String,
        /// The host's outcome for this reference. `None` until the model
        /// build's resolution pass has run.
        resolution: Option<CslResolution>,
    },
}

/// Outcome of resolving a CSL block reference against the Team host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CslResolution {
    /// The block publishes this table or view.
    Resolved {
        schema_name: Option<String>,
        table_name: String,
    },
    /// The host rejected the reference. Lineage shows an error diagnostic,
    /// and query planning fails with this message.
    Rejected(CslResolutionError),
}

/// A rejected CSL block resolution: the host's stable error code and its
/// message, carried verbatim into diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CslResolutionError {
    pub code: String,
    pub message: String,
}

/// A domain entity, typically representing a database table or view.
///
/// Entities contain dimensions (attributes for grouping/filtering),
/// measures (numeric values for aggregation), and relationships to other entities.
#[derive(Debug, Clone)]
pub struct Entity {
    pub name: String,
    pub label: Option<String>,
    pub description: Option<String>,
    /// Alternate business names for catalog/search metadata.
    pub synonyms: Vec<String>,
    /// The physical backing of this entity. `None` means the entity declares
    /// no source at all; building a scan for it fails at plan time, as does
    /// a `CslBlock` source without a successful resolution.
    pub source: Option<EntitySource>,
    /// Dimension names that uniquely identify rows at this entity's grain.
    pub primary_key: Vec<String>,
    pub time_dimension: Option<String>,
    pub dimensions: Vec<Dimension>,
    pub measures: Vec<Measure>,
    pub relationships: Vec<Relationship>,
    pub spans: EntitySpans,
}

impl Entity {
    /// The physical table name, when this entity is table-backed — declared
    /// directly or published by a resolved CSL block.
    pub fn table_name(&self) -> Option<&str> {
        match &self.source {
            Some(EntitySource::Table { table_name, .. }) => Some(table_name),
            Some(EntitySource::CslBlock {
                resolution: Some(CslResolution::Resolved { table_name, .. }),
                ..
            }) => Some(table_name),
            _ => None,
        }
    }

    /// The schema qualifying the physical table, when declared.
    pub fn schema_name(&self) -> Option<&str> {
        match &self.source {
            Some(EntitySource::Table { schema_name, .. }) => schema_name.as_deref(),
            Some(EntitySource::CslBlock {
                resolution: Some(CslResolution::Resolved { schema_name, .. }),
                ..
            }) => schema_name.as_deref(),
            _ => None,
        }
    }

    /// The backing SQL, when this entity is query-backed.
    pub fn query(&self) -> Option<&str> {
        match &self.source {
            Some(EntitySource::Query(sql)) => Some(sql),
            _ => None,
        }
    }

    /// The authored (package, block) pair, when this entity is CSL-sourced.
    /// Present whether or not resolution succeeded.
    pub fn csl_block_ref(&self) -> Option<(&str, &str)> {
        match &self.source {
            Some(EntitySource::CslBlock { package, block, .. }) => Some((package, block)),
            _ => None,
        }
    }

    /// Find a measure of this entity by name.
    pub fn find_measure(&self, name: &str) -> Option<&Measure> {
        self.measures.iter().find(|measure| measure.name == name)
    }

    /// The base measure of a cumulative `measure`; `None` if it is not cumulative or the base is missing.
    pub fn cumulative_base(&self, measure: &Measure) -> Option<&Measure> {
        match &measure.kind {
            MeasureKind::Cumulative(cumulative) => self.find_measure(&cumulative.base),
            MeasureKind::Simple(_) | MeasureKind::Derived | MeasureKind::NonAdditive(_) => None,
        }
    }
}

/// A dimension is a field used for filtering, grouping, or display in queries.
///
/// Examples include dates, names, categories, and other attributes by which
/// data can be organized or filtered.
#[derive(Debug, Clone)]
pub struct Dimension {
    pub name: String,
    pub label: Option<String>,
    pub description: Option<String>,
    /// Alternate business names for catalog/search metadata.
    pub synonyms: Vec<String>,
    pub data_type: DataType,
    pub hidden: bool,
    pub expr: String,
    pub spans: DimensionSpans,
}

/// A measure is a field used for numerical analysis, typically aggregated.
///
/// Examples include sums of amounts, counts of records, or averages of values.
/// A simple measure aggregates its expr, a derived measure combines other
/// measures, a cumulative measure windows a base measure over time, and a
/// non-additive measure aggregates only the rows at the first or last date.
#[derive(Debug, Clone)]
pub struct Measure {
    pub name: String,
    pub label: Option<String>,
    pub description: Option<String>,
    /// Alternate business names for catalog/search metadata.
    pub synonyms: Vec<String>,
    pub data_type: DataType,
    pub hidden: bool,
    pub expr: String,
    pub kind: MeasureKind,
    pub filter: Option<String>,
    pub spans: MeasureSpans,
}

impl Measure {
    /// The aggregation of a simple or non-additive measure; `None` for derived and cumulative measures.
    ///
    /// Ask this, not `matches!(kind, MeasureKind::Simple(_))`, whenever the question is whether a
    /// measure aggregates rows: a non-additive measure does too.
    pub fn aggregation_type(&self) -> Option<&AggregationType> {
        match &self.kind {
            MeasureKind::Simple(aggregation_type) => Some(aggregation_type),
            MeasureKind::NonAdditive(non_additive) => Some(&non_additive.aggregation),
            MeasureKind::Derived | MeasureKind::Cumulative(_) => None,
        }
    }

    /// Returns true if this measure is derived.
    /// Derived measures reference other measures in their expr and use
    /// post-aggregation semantics.
    pub fn is_derived(&self) -> bool {
        matches!(self.kind, MeasureKind::Derived)
    }

    /// Returns true if this measure applies a cumulative window to a base measure.
    pub fn is_cumulative(&self) -> bool {
        matches!(self.kind, MeasureKind::Cumulative(_))
    }
}

/// How a measure is computed.
#[derive(Debug, Clone, PartialEq)]
pub enum MeasureKind {
    /// Aggregates the measure's expr.
    Simple(AggregationType),
    /// Combines other measures after aggregation; has no aggregation of its own.
    Derived,
    /// Applies a cumulative window to a base measure.
    Cumulative(CumulativeMeasure),
    /// Aggregates only the rows at the first or last value of a date dimension.
    NonAdditive(NonAdditiveMeasure),
}

/// A measure that must not be summed across dates, such as an account balance.
#[derive(Debug, Clone, PartialEq)]
pub struct NonAdditiveMeasure {
    /// The aggregation applied to the rows at the chosen date.
    pub aggregation: AggregationType,
    /// A date or datetime dimension of the same entity; the entity's `time_dimension` when the block names none.
    pub dimension: String,
    pub window_choice: WindowChoice,
    /// Dimensions whose values each get their own date, in SMDL order; empty for one date per group.
    pub window_groupings: Vec<String>,
}

/// Which value of a non-additive measure's dimension counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowChoice {
    First,
    Last,
}

impl WindowChoice {
    const VARIANTS: [Self; 2] = [Self::First, Self::Last];

    /// The name `window_choice` is written with.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::First => "first",
            Self::Last => "last",
        }
    }
}

impl std::str::FromStr for WindowChoice {
    type Err = &'static str;

    /// Reads the name in any case.
    fn from_str(name: &str) -> std::result::Result<Self, Self::Err> {
        Self::VARIANTS
            .into_iter()
            .find(|choice| name.eq_ignore_ascii_case(choice.as_str()))
            .ok_or("window_choice must be first or last")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CumulativeMeasure {
    /// Base measure in the same entity; the provider checks it is a sum or count measure.
    pub base: String,
    pub frame: CumulativeFrame,
    pub time_dimension: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CumulativeFrame {
    Rolling { count: u32, unit: CumulativeUnit },
    ToDate(CumulativeGrain),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CumulativeUnit {
    Day,
    Week,
    Month,
    Quarter,
    Year,
}

impl CumulativeUnit {
    const VARIANTS: [Self; 5] = [Self::Day, Self::Week, Self::Month, Self::Quarter, Self::Year];

    /// The plural name: `weeks`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Day => "days",
            Self::Week => "weeks",
            Self::Month => "months",
            Self::Quarter => "quarters",
            Self::Year => "years",
        }
    }

    /// The singular name: `week`.
    pub fn singular(self) -> &'static str {
        let plural = self.as_str();
        plural.strip_suffix('s').unwrap_or(plural)
    }

    /// A window of `count` units as SMDL writes it: `1 month`, `3 months`.
    pub fn window(self, count: u32) -> String {
        let name = if count == 1 { self.singular() } else { self.as_str() };
        format!("{count} {name}")
    }

    /// `count` units as the (months, days) of an interval; `None` when the interval does not fit in i32.
    pub fn months_days(self, count: u32) -> Option<(i32, i32)> {
        let count = i32::try_from(count).ok()?;
        Some(match self {
            Self::Day => (0, count),
            Self::Week => (0, count.checked_mul(7)?),
            Self::Month => (count, 0),
            Self::Quarter => (count.checked_mul(3)?, 0),
            Self::Year => (count.checked_mul(12)?, 0),
        })
    }
}

impl std::str::FromStr for CumulativeUnit {
    type Err = &'static str;

    /// Reads the singular or the plural name, in any case.
    fn from_str(name: &str) -> std::result::Result<Self, Self::Err> {
        Self::VARIANTS
            .into_iter()
            .find(|unit| name.eq_ignore_ascii_case(unit.as_str()) || name.eq_ignore_ascii_case(unit.singular()))
            .ok_or("window unit must be day, week, month, quarter, or year")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CumulativeGrain {
    Day,
    Week,
    Month,
    Quarter,
    Year,
    All,
}

impl CumulativeGrain {
    const VARIANTS: [Self; 6] = [Self::Day, Self::Week, Self::Month, Self::Quarter, Self::Year, Self::All];

    /// The name `grain_to_date` is written with.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
            Self::Quarter => "quarter",
            Self::Year => "year",
            Self::All => "all",
        }
    }

    /// The `date_trunc` unit that starts each period, the grain's own name; `None` for `All`, which never resets.
    pub fn date_trunc_unit(self) -> Option<&'static str> {
        match self {
            Self::Day | Self::Week | Self::Month | Self::Quarter | Self::Year => Some(self.as_str()),
            Self::All => None,
        }
    }
}

impl std::str::FromStr for CumulativeGrain {
    type Err = &'static str;

    /// Reads the name in any case.
    fn from_str(name: &str) -> std::result::Result<Self, Self::Err> {
        Self::VARIANTS
            .into_iter()
            .find(|grain| name.eq_ignore_ascii_case(grain.as_str()))
            .ok_or("grain_to_date must be day, week, month, quarter, year, or all")
    }
}

/// A relationship defines how two entities are connected.
///
/// Relationships are used to automatically generate JOIN clauses when
/// a query references fields from multiple entities.
#[derive(Debug, Clone)]
pub struct Relationship {
    pub name: String,
    pub label: Option<String>,
    pub join_type: JoinType,
    pub expr: String,

    // NOTE: following fields are temporary and should be extracted from the join expression
    //       using DataFusion parser
    pub from_entity: String,
    pub to_entity: String,
    pub spans: RelationshipSpans,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum JoinType {
    OneToOne,
    OneToMany,
    ManyToOne,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum DataType {
    Integer,
    Float,
    Number, // backward-compatible synonym for Float
    Decimal,
    Text,
    Date,
    Datetime,
    Boolean,
}

#[derive(Clone, Debug, PartialEq)]
pub enum AggregationType {
    Sum,
    Count,
    CountDistinct,
    Avg,
    Min,
    Max,
    Median,
    Custom,
}

#[cfg(test)]
mod tests {
    /// What one grant reaches, now that a grant names schemas rather than
    /// carrying a full-model flag beside a domain list.
    ///
    /// The flag it replaces dominated: holding the model granted every domain
    /// with it, so the one state Team could not express was "the ungoverned
    /// model, and none of the projections of it". `main` is reserved rather
    /// than renameable, so it is named in a grant like any domain.
    #[test]
    fn granted_domains_resolve_by_name() {
        struct Case {
            name: &'static str,
            granted: GrantedDomains,
            /// (schema, whether it is granted)
            expected: &'static [(&'static str, bool)],
        }

        let cases = [
            Case {
                // The state the flag could not express. It restricts no rows -
                // a domain is a projection of the model - and is not meant to:
                // it says which schemas the caller may qualify a query with.
                name: "the model alone",
                granted: GrantedDomains::of_domains(["main".to_string()]),
                expected: &[("main", true), ("emea_sales", false)],
            },
            Case {
                // The governed case, and the one that must not regress.
                name: "one domain alone",
                granted: GrantedDomains::of_domains(["emea_sales".to_string()]),
                expected: &[("emea_sales", true), ("main", false), ("asia_sales", false)],
            },
            Case {
                name: "the model and one domain",
                granted: GrantedDomains::of_domains(["main".to_string(), "emea_sales".to_string()]),
                expected: &[("main", true), ("emea_sales", true), ("asia_sales", false)],
            },
            Case {
                // What the flag meant, kept as a token so every grant that
                // predates named model access migrates to it unchanged. It
                // carries domains the layer has not declared yet.
                name: "every domain",
                granted: GrantedDomains::everything(),
                expected: &[("main", true), ("emea_sales", true), ("declared_later", true)],
            },
            Case {
                name: "nothing",
                granted: GrantedDomains::nothing(),
                expected: &[("main", false), ("emea_sales", false)],
            },
        ];

        for case in cases {
            for (schema, expected) in case.expected {
                assert_eq!(
                    case.granted.grants(schema),
                    *expected,
                    "{}: grants({schema})",
                    case.name
                );
            }
        }
    }

    #[test]
    fn granted_domains_reach_something_only_when_a_name_is_held() {
        assert!(!GrantedDomains::nothing().grants_anything());
        assert!(GrantedDomains::of_domains(["main".to_string()]).grants_anything());
        assert!(GrantedDomains::everything().grants_anything());
    }

    use super::*;
    use crate::metadata::{
        DimensionBuilder, EntityBuilder, MeasureBuilder, MetadataBuilder, RelationshipBuilder, SourceMap,
    };
    use std::sync::Arc;

    fn create_test_metadata() -> Metadata {
        let customer = EntityBuilder::new("customer")
            .dimension(DimensionBuilder::new("id").build())
            .dimension(DimensionBuilder::new("name").build())
            .build();

        let order = EntityBuilder::new("order")
            .dimension(DimensionBuilder::new("id").build())
            .dimension(DimensionBuilder::new("date").build())
            .measure(MeasureBuilder::new("amount").build())
            .relationship(
                RelationshipBuilder::new("order_to_customer")
                    .join_type(JoinType::ManyToOne)
                    .expr("order.customer_id = customer.id")
                    .from_entity("order")
                    .to_entity("customer")
                    .build(),
            )
            .build();

        let product = EntityBuilder::new("product")
            .dimension(DimensionBuilder::new("id").build())
            .dimension(DimensionBuilder::new("name").build())
            .dimension(DimensionBuilder::new("category").build())
            .build();

        let order_item = EntityBuilder::new("order_item")
            .dimension(DimensionBuilder::new("id").build())
            .measure(MeasureBuilder::new("quantity").build())
            .measure(MeasureBuilder::new("price").build())
            .relationship(
                RelationshipBuilder::new("item_to_order")
                    .join_type(JoinType::ManyToOne)
                    .expr("order_item.order_id = order.id")
                    .from_entity("order_item")
                    .to_entity("order")
                    .build(),
            )
            .relationship(
                RelationshipBuilder::new("item_to_product")
                    .join_type(JoinType::ManyToOne)
                    .expr("order_item.product_id = product.id")
                    .from_entity("order_item")
                    .to_entity("product")
                    .build(),
            )
            .build();

        MetadataBuilder::new()
            .entity(customer)
            .entity(order)
            .entity(product)
            .entity(order_item)
            .build()
    }

    fn domain_entity_rule(entity: &str, fields: FieldSelection) -> DomainEntityRule {
        DomainEntityRule {
            entity: entity.to_string(),
            fields,
            spans: Default::default(),
        }
    }

    fn domain_filter(name: &str, expr: &str) -> DomainFilterDefinition {
        DomainFilterDefinition {
            name: name.to_string(),
            expr: expr.to_string(),
            unfiltered: Vec::new(),
            spans: Default::default(),
        }
    }

    #[test]
    fn metadata_new_initializes_domains_and_templates_empty() {
        let metadata = Metadata::new(
            "1.0.0",
            "catalog",
            "Catalog",
            "main",
            "postgres",
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Arc::new(SourceMap::default()),
        );

        assert!(metadata.domains.is_empty());
        assert!(metadata.domain_templates.is_empty());
    }

    #[test]
    fn metadata_builder_stores_inline_domain_definitions() {
        let domain = DomainDefinition {
            name: "emea_sales".to_string(),
            label: Some("EMEA Sales".to_string()),
            description: Some("Sales constrained to EMEA customers".to_string()),
            source: DomainSource::Inline {
                entities: vec![
                    domain_entity_rule("orders", FieldSelection::All),
                    domain_entity_rule(
                        "customers",
                        FieldSelection::Include(vec!["customer_id".to_string(), "country_name".to_string()]),
                    ),
                    domain_entity_rule("countries", FieldSelection::Include(Vec::new())),
                ],
                filters: vec![domain_filter("emea_only", "countries.region = 'EMEA'")],
            },
            spans: Default::default(),
        };

        let metadata = MetadataBuilder::new()
            .entity(EntityBuilder::new("orders").build())
            .domain(domain.clone())
            .build();

        assert_eq!(metadata.domains, vec![domain]);
        assert!(metadata.domain_templates.is_empty());
    }

    #[test]
    fn metadata_builder_stores_template_backed_domain_definitions() {
        let template = DomainTemplateDefinition {
            name: "regional_sales".to_string(),
            parameters: vec![DomainTemplateParameter {
                name: "region".to_string(),
                value_type: ParameterValueType::Text,
                spans: Default::default(),
            }],
            entities: vec![
                domain_entity_rule("orders", FieldSelection::All),
                domain_entity_rule("countries", FieldSelection::Include(Vec::new())),
            ],
            filters: vec![domain_filter("region_only", "countries.region = ${region}")],
            spans: Default::default(),
        };
        let domain = DomainDefinition {
            name: "emea_sales".to_string(),
            label: Some("EMEA Sales".to_string()),
            description: None,
            source: DomainSource::TemplateInstance {
                template: "regional_sales".to_string(),
                values: vec![DomainTemplateValue {
                    parameter: "region".to_string(),
                    value: DomainTemplateValueLiteral::Text("EMEA".to_string()),
                    spans: Default::default(),
                }],
            },
            spans: Default::default(),
        };

        let metadata = MetadataBuilder::new()
            .domain_template(template.clone())
            .domain(domain.clone())
            .build();

        assert_eq!(metadata.domain_templates, vec![template]);
        assert_eq!(metadata.domains, vec![domain]);
    }

    #[test]
    fn test_relationship_graph() {
        let metadata = create_test_metadata();

        // Check that the graph contains all entities
        assert!(metadata.relationship_graph.contains_entity("customer"));
        assert!(metadata.relationship_graph.contains_entity("order"));
        assert!(metadata.relationship_graph.contains_entity("product"));
        assert!(metadata.relationship_graph.contains_entity("order_item"));

        // Check relationships from order_item
        let order_item_rels = metadata.relationship_graph.declared_edges_from("order_item");
        assert_eq!(order_item_rels.len(), 2);

        // Check relationships from order
        let order_rels = metadata.relationship_graph.declared_edges_from("order");
        assert_eq!(order_rels.len(), 1);
        assert_eq!(order_rels[0].to_entity, "customer");
        assert_eq!(order_rels[0].join_type, JoinType::ManyToOne);

        // Customer and product should have no outgoing relationships
        assert!(metadata.relationship_graph.declared_edges_from("customer").is_empty());
        assert!(metadata.relationship_graph.declared_edges_from("product").is_empty());
    }

    #[test]
    fn test_find_path() {
        let metadata = create_test_metadata();

        // Direct paths
        let path = metadata.find_path("order", "customer").unwrap();
        assert_eq!(path, vec!["order", "customer"]);

        let path = metadata.find_path("order_item", "order").unwrap();
        assert_eq!(path, vec!["order_item", "order"]);

        let path = metadata.find_path("order_item", "product").unwrap();
        assert_eq!(path, vec!["order_item", "product"]);

        // Multi-hop path
        let path = metadata.find_path("order_item", "customer").unwrap();
        assert_eq!(path, vec!["order_item", "order", "customer"]);

        // No path
        assert!(metadata.find_path("customer", "product").is_none());
        assert!(metadata.find_path("product", "order").is_none());

        // Path to self
        let path = metadata.find_path("order", "order").unwrap();
        assert_eq!(path, vec!["order"]);
    }

    #[test]
    fn test_find_all_shortest_paths() {
        let metadata = create_test_metadata();

        // Single direct path: one entry, identical to find_path.
        let paths = metadata.find_all_shortest_paths("order", "customer");
        assert_eq!(paths, vec![vec!["order".to_string(), "customer".to_string()]]);

        // Single multi-hop path.
        let paths = metadata.find_all_shortest_paths("order_item", "customer");
        assert_eq!(
            paths,
            vec![vec![
                "order_item".to_string(),
                "order".to_string(),
                "customer".to_string()
            ]]
        );

        // Self path: one element, mirrors find_path.
        let paths = metadata.find_all_shortest_paths("order", "order");
        assert_eq!(paths, vec![vec!["order".to_string()]]);

        // Unreachable: empty.
        assert!(metadata.find_all_shortest_paths("customer", "product").is_empty());

        // Diamond topology: two equal-length paths.
        // a -> b -> d and a -> c -> d, both length 2.
        let diamond = MetadataBuilder::new()
            .entity(
                EntityBuilder::new("a")
                    .table_name("a")
                    .relationship(
                        RelationshipBuilder::new("a_to_b")
                            .join_type(JoinType::ManyToOne)
                            .expr("a.b_id = b.id")
                            .from_entity("a")
                            .to_entity("b")
                            .build(),
                    )
                    .relationship(
                        RelationshipBuilder::new("a_to_c")
                            .join_type(JoinType::ManyToOne)
                            .expr("a.c_id = c.id")
                            .from_entity("a")
                            .to_entity("c")
                            .build(),
                    )
                    .build(),
            )
            .entity(
                EntityBuilder::new("b")
                    .table_name("b")
                    .relationship(
                        RelationshipBuilder::new("b_to_d")
                            .join_type(JoinType::ManyToOne)
                            .expr("b.d_id = d.id")
                            .from_entity("b")
                            .to_entity("d")
                            .build(),
                    )
                    .build(),
            )
            .entity(
                EntityBuilder::new("c")
                    .table_name("c")
                    .relationship(
                        RelationshipBuilder::new("c_to_d")
                            .join_type(JoinType::ManyToOne)
                            .expr("c.d_id = d.id")
                            .from_entity("c")
                            .to_entity("d")
                            .build(),
                    )
                    .build(),
            )
            .entity(EntityBuilder::new("d").table_name("d").build())
            .build();

        let mut paths = diamond.find_all_shortest_paths("a", "d");
        paths.sort(); // already sorted by impl, but normalize for assert
        assert_eq!(
            paths,
            vec![
                vec!["a".to_string(), "b".to_string(), "d".to_string()],
                vec!["a".to_string(), "c".to_string(), "d".to_string()],
            ]
        );

        // Sanity: a -> b is a unique single-hop path (b is only reachable
        // from a, not via c).
        let paths = diamond.find_all_shortest_paths("a", "b");
        assert_eq!(paths, vec![vec!["a".to_string(), "b".to_string()]]);

        let parallel = MetadataBuilder::new()
            .entity(
                EntityBuilder::new("orders")
                    .relationship(
                        RelationshipBuilder::new("orders_to_billing_date")
                            .join_type(JoinType::ManyToOne)
                            .expr("orders.billing_date_id = dim_date.id")
                            .from_entity("orders")
                            .to_entity("dim_date")
                            .build(),
                    )
                    .relationship(
                        RelationshipBuilder::new("orders_to_shipping_date")
                            .join_type(JoinType::ManyToOne)
                            .expr("orders.shipping_date_id = dim_date.id")
                            .from_entity("orders")
                            .to_entity("dim_date")
                            .build(),
                    )
                    .build(),
            )
            .entity(EntityBuilder::new("dim_date").build())
            .build();

        let paths = parallel.find_all_shortest_paths("orders", "dim_date");
        assert_eq!(paths, vec![vec!["orders".to_string(), "dim_date".to_string()]]);
    }

    #[test]
    fn test_join_paths() {
        let metadata = create_test_metadata();

        // Paths from order_item to all other entities
        let others = vec!["order".to_string(), "customer".to_string(), "product".to_string()];
        let paths = metadata.join_paths("order_item", &others);

        assert_eq!(paths.len(), 3);
        assert!(paths.contains(&vec!["order_item".to_string(), "order".to_string()]));
        assert!(paths.contains(&vec!["order_item".to_string(), "product".to_string()]));
        assert!(paths.contains(&vec![
            "order_item".to_string(),
            "order".to_string(),
            "customer".to_string()
        ]));

        // Paths from order
        let others = vec!["customer".to_string()];
        let paths = metadata.join_paths("order", &others);

        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0], vec!["order".to_string(), "customer".to_string()]);

        // No paths should be found
        let others = vec!["product".to_string()];
        let paths = metadata.join_paths("order", &others);

        assert_eq!(paths.len(), 0);
    }

    #[test]
    fn test_find_entity() {
        let metadata = create_test_metadata();

        let entity = metadata.find_entity("order");
        assert!(entity.is_some());
        assert_eq!(entity.unwrap().name, "order");

        let entity = metadata.find_entity("customer");
        assert!(entity.is_some());
        assert_eq!(entity.unwrap().name, "customer");

        let entity = metadata.find_entity("non_existent");
        assert!(entity.is_none());
    }

    #[test]
    fn test_find_dimension() {
        let metadata = create_test_metadata();

        // Test finding existing dimensions
        let dimension = metadata.find_dimension("customer", "name");
        assert!(dimension.is_some());
        assert_eq!(dimension.unwrap().name, "name");

        let dimension = metadata.find_dimension("order", "date");
        assert!(dimension.is_some());
        assert_eq!(dimension.unwrap().name, "date");

        // Test finding dimension in non-existent entity
        let dimension = metadata.find_dimension("non_existent", "name");
        assert!(dimension.is_none());

        // Test finding non-existent dimension in existing entity
        let dimension = metadata.find_dimension("customer", "non_existent");
        assert!(dimension.is_none());
    }

    #[test]
    fn test_find_measure() {
        let metadata = create_test_metadata();

        // Test finding existing measures
        let measure = metadata.find_measure("order", "amount");
        assert!(measure.is_some());
        assert_eq!(measure.unwrap().name, "amount");

        let measure = metadata.find_measure("order_item", "quantity");
        assert!(measure.is_some());
        assert_eq!(measure.unwrap().name, "quantity");

        // Test finding measure in non-existent entity
        let measure = metadata.find_measure("non_existent", "amount");
        assert!(measure.is_none());

        // Test finding non-existent measure in existing entity
        let measure = metadata.find_measure("order", "non_existent");
        assert!(measure.is_none());

        // Test finding a dimension as a measure (should return None)
        let measure = metadata.find_measure("customer", "name");
        assert!(measure.is_none());
    }

    #[test]
    fn test_verify_entities() {
        let metadata = create_test_metadata();

        // Test with all existing entities
        let entities = HashSet::from(["customer".to_string(), "order".to_string()]);
        let result = metadata.verify_entities(&entities);
        assert!(result.is_ok());

        // Test with a non-existent entity
        let entities = HashSet::from(["customer".to_string(), "non_existent".to_string()]);
        let result = metadata.verify_entities(&entities);
        assert!(result.is_err());
        match result {
            Err(SemanticError::EntityNotFound(name)) => assert_eq!(name, "non_existent"),
            _ => panic!("Expected EntityNotFound error"),
        }
    }

    #[test]
    fn cumulative_unit_parses_singular_or_plural_in_any_case() {
        let refused = Err("window unit must be day, week, month, quarter, or year");
        for (name, expected) in [
            ("day", Ok(CumulativeUnit::Day)),
            ("Days", Ok(CumulativeUnit::Day)),
            ("WEEK", Ok(CumulativeUnit::Week)),
            ("weeks", Ok(CumulativeUnit::Week)),
            ("Month", Ok(CumulativeUnit::Month)),
            ("MONTHS", Ok(CumulativeUnit::Month)),
            ("quarter", Ok(CumulativeUnit::Quarter)),
            ("QuArTeRs", Ok(CumulativeUnit::Quarter)),
            ("YEAR", Ok(CumulativeUnit::Year)),
            ("years", Ok(CumulativeUnit::Year)),
            ("dayss", refused),
            ("s", refused),
            ("", refused),
            ("fortnight", refused),
        ] {
            assert_eq!(name.parse::<CumulativeUnit>(), expected, "{name:?}");
        }
    }

    #[test]
    fn cumulative_grain_parses_in_any_case() {
        let refused = Err("grain_to_date must be day, week, month, quarter, year, or all");
        for (name, expected) in [
            ("day", Ok(CumulativeGrain::Day)),
            ("Week", Ok(CumulativeGrain::Week)),
            ("MONTH", Ok(CumulativeGrain::Month)),
            ("Quarter", Ok(CumulativeGrain::Quarter)),
            ("year", Ok(CumulativeGrain::Year)),
            ("ALL", Ok(CumulativeGrain::All)),
            // A grain has no plural.
            ("months", refused),
            ("", refused),
            ("fortnight", refused),
        ] {
            assert_eq!(name.parse::<CumulativeGrain>(), expected, "{name:?}");
        }
    }

    /// The names are what the metadata service writes, so other services read them.
    #[test]
    fn cumulative_names_round_trip() {
        for (unit, name, singular) in [
            (CumulativeUnit::Day, "days", "day"),
            (CumulativeUnit::Week, "weeks", "week"),
            (CumulativeUnit::Month, "months", "month"),
            (CumulativeUnit::Quarter, "quarters", "quarter"),
            (CumulativeUnit::Year, "years", "year"),
        ] {
            assert_eq!(unit.as_str(), name);
            assert_eq!(name.parse::<CumulativeUnit>(), Ok(unit));
            assert_eq!(unit.singular(), singular);
            assert_eq!(singular.parse::<CumulativeUnit>(), Ok(unit));
        }
        for (grain, name, date_trunc_unit) in [
            (CumulativeGrain::Day, "day", Some("day")),
            (CumulativeGrain::Week, "week", Some("week")),
            (CumulativeGrain::Month, "month", Some("month")),
            (CumulativeGrain::Quarter, "quarter", Some("quarter")),
            (CumulativeGrain::Year, "year", Some("year")),
            (CumulativeGrain::All, "all", None),
        ] {
            assert_eq!(grain.as_str(), name);
            assert_eq!(name.parse::<CumulativeGrain>(), Ok(grain));
            assert_eq!(grain.date_trunc_unit(), date_trunc_unit, "{name}");
        }
    }

    #[test]
    fn months_days_refuses_the_first_count_beyond_i32() {
        // (unit, largest count that fits, its interval)
        for (unit, largest, interval) in [
            (CumulativeUnit::Day, 2_147_483_647, (0, 2_147_483_647)),
            (CumulativeUnit::Week, 306_783_378, (0, 2_147_483_646)),
            (CumulativeUnit::Month, 2_147_483_647, (2_147_483_647, 0)),
            (CumulativeUnit::Quarter, 715_827_882, (2_147_483_646, 0)),
            (CumulativeUnit::Year, 178_956_970, (2_147_483_640, 0)),
        ] {
            assert_eq!(unit.months_days(largest), Some(interval), "{unit:?}");
            assert_eq!(unit.months_days(largest + 1), None, "{unit:?}");
        }
    }
}
