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

use crate::metadata::{
    AggregationType, ConnectionParameterDefinition, ConnectionParameterSpans, CslResolution, CslResolutionError,
    DataType, Dimension, DomainDefinition, DomainTemplateDefinition, Entity, EntitySource, JoinType, Measure,
    MeasureKind, Metadata, ParameterValueType, Relationship, SourceMap, DEFAULT_CATALOG_NAME, DEFAULT_SCHEMA_NAME,
};
use std::sync::Arc;

// =============================================================================
// MetadataBuilder
// =============================================================================

pub struct MetadataBuilder {
    version: String,
    catalog_name: String,
    catalog_label: String,
    schema: String,
    platform: String,
    entities: Vec<Entity>,
    domains: Vec<DomainDefinition>,
    domain_templates: Vec<DomainTemplateDefinition>,
    connection_parameters: Vec<ConnectionParameterDefinition>,
}

impl MetadataBuilder {
    pub fn new() -> Self {
        Self {
            version: "1.0.0".to_string(),
            catalog_name: DEFAULT_CATALOG_NAME.to_string(),
            catalog_label: DEFAULT_CATALOG_NAME.to_string(),
            schema: DEFAULT_SCHEMA_NAME.to_string(),
            platform: "postgres".to_string(),
            entities: vec![],
            domains: vec![],
            domain_templates: vec![],
            connection_parameters: vec![],
        }
    }

    pub fn catalog(mut self, catalog: &str) -> Self {
        self.catalog_name = catalog.to_string();
        self
    }

    pub fn schema(mut self, schema: &str) -> Self {
        self.schema = schema.to_string();
        self
    }

    pub fn platform(mut self, platform: &str) -> Self {
        self.platform = platform.to_string();
        self
    }

    pub fn entity(mut self, entity: Entity) -> Self {
        self.entities.push(entity);
        self
    }

    pub fn domain(mut self, domain: DomainDefinition) -> Self {
        self.domains.push(domain);
        self
    }

    pub fn connection_parameter(mut self, name: &str, value_type: ParameterValueType) -> Self {
        self.connection_parameters.push(ConnectionParameterDefinition {
            name: name.to_string(),
            value_type,
            spans: ConnectionParameterSpans::default(),
        });
        self
    }

    pub fn domain_template(mut self, domain_template: DomainTemplateDefinition) -> Self {
        self.domain_templates.push(domain_template);
        self
    }

    pub fn build(self) -> Metadata {
        Metadata::new(
            &self.version,
            &self.catalog_name,
            &self.catalog_label,
            &self.schema,
            &self.platform,
            self.entities,
            self.domains,
            self.domain_templates,
            Arc::new(SourceMap::default()),
        )
        .with_connection_parameters(self.connection_parameters)
    }
}

// =============================================================================
// EntityBuilder
// =============================================================================

pub struct EntityBuilder {
    entity: Entity,
    schema_name: Option<String>,
    table_name: Option<String>,
    query: Option<String>,
    csl: Option<(String, String)>,
    csl_error: Option<CslResolutionError>,
}

impl EntityBuilder {
    pub fn new(name: &str) -> Self {
        Self {
            entity: Entity {
                name: name.to_string(),
                label: None,
                description: None,
                synonyms: vec![],
                source: None,
                primary_key: vec![],
                time_dimension: None,
                dimensions: vec![],
                measures: vec![],
                relationships: vec![],
                spans: Default::default(),
            },
            schema_name: None,
            table_name: None,
            query: None,
            csl: None,
            csl_error: None,
        }
    }

    pub fn label(mut self, label: &str) -> Self {
        self.entity.label = Some(label.to_string());
        self
    }

    pub fn description(mut self, description: &str) -> Self {
        self.entity.description = Some(description.to_string());
        self
    }

    pub fn synonyms<I, S>(mut self, synonyms: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.entity.synonyms = synonyms.into_iter().map(Into::into).collect();
        self
    }

    pub fn schema_name(mut self, schema_name: &str) -> Self {
        self.schema_name = Some(schema_name.to_string());
        self
    }

    pub fn table_name(mut self, table_name: &str) -> Self {
        self.table_name = Some(table_name.to_string());
        self
    }

    pub fn query(mut self, query: &str) -> Self {
        self.query = Some(query.to_string());
        self
    }

    /// Attach a CSL block reference. Combine with `table_name` for a resolved
    /// entity, or with `csl_resolution_error` for a rejected one.
    pub fn csl_source(mut self, package: &str, block: &str) -> Self {
        self.csl = Some((package.to_string(), block.to_string()));
        self
    }

    /// Mark the CSL block reference as failed. Requires `csl_source`.
    pub fn csl_resolution_error(mut self, code: &str, message: &str) -> Self {
        assert!(
            self.csl.is_some(),
            "entity '{}': csl_resolution_error requires csl_source",
            self.entity.name
        );
        self.csl_error = Some(CslResolutionError {
            code: code.to_string(),
            message: message.to_string(),
        });
        self
    }

    pub fn primary_key<I, S>(mut self, fields: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.entity.primary_key = fields.into_iter().map(Into::into).collect();
        self
    }

    pub fn time_dimension(mut self, name: &str) -> Self {
        self.entity.time_dimension = Some(name.to_string());
        self
    }

    pub fn dimension(mut self, dimension: Dimension) -> Self {
        self.entity.dimensions.push(dimension);
        self
    }

    pub fn measure(mut self, measure: Measure) -> Self {
        self.entity.measures.push(measure);
        self
    }

    pub fn relationship(mut self, relationship: Relationship) -> Self {
        self.entity.relationships.push(relationship);
        self
    }

    pub fn build(mut self) -> Entity {
        // Table takes precedence over query, mirroring the scan builder's
        // historical dispatch order; a table alongside a CSL pair models a
        // successfully resolved block. The builder stays validation-free: a
        // schema_name without a table_name is dropped and the entity ends up
        // sourceless, failing at plan time like any other backing-less entity.
        self.entity.source = match (self.table_name, self.query, self.csl) {
            (Some(table_name), _, Some((package, block))) => Some(EntitySource::CslBlock {
                package,
                block,
                resolution: Some(CslResolution::Resolved {
                    schema_name: self.schema_name,
                    table_name,
                }),
            }),
            (Some(table_name), _, None) => Some(EntitySource::Table {
                schema_name: self.schema_name,
                table_name,
            }),
            (None, Some(sql), _) => Some(EntitySource::Query(sql)),
            (None, None, Some((package, block))) => Some(EntitySource::CslBlock {
                package,
                block,
                resolution: self.csl_error.map(CslResolution::Rejected),
            }),
            (None, None, None) => None,
        };
        self.entity
    }
}

// =============================================================================
// DimensionBuilder
// =============================================================================

pub struct DimensionBuilder {
    dimension: Dimension,
}

impl DimensionBuilder {
    pub fn new(name: &str) -> Self {
        Self {
            dimension: Dimension {
                name: name.to_string(),
                label: name.to_string().into(),
                description: None,
                synonyms: vec![],
                data_type: DataType::Text,
                hidden: false,
                expr: name.to_string(),
                spans: Default::default(),
            },
        }
    }

    pub fn label(mut self, label: &str) -> Self {
        self.dimension.label = label.to_string().into();
        self
    }

    pub fn description(mut self, description: &str) -> Self {
        self.dimension.description = description.to_string().into();
        self
    }

    pub fn synonyms<I, S>(mut self, synonyms: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.dimension.synonyms = synonyms.into_iter().map(Into::into).collect();
        self
    }

    pub fn data_type(mut self, data_type: DataType) -> Self {
        self.dimension.data_type = data_type;
        self
    }

    pub fn hidden(mut self, hidden: bool) -> Self {
        self.dimension.hidden = hidden;
        self
    }

    pub fn expr(mut self, expr: &str) -> Self {
        self.dimension.expr = expr.to_string();
        self
    }

    pub fn build(self) -> Dimension {
        self.dimension
    }
}

// =============================================================================
// MeasureBuilder
// =============================================================================

pub struct MeasureBuilder {
    measure: Measure,
}

impl MeasureBuilder {
    pub fn new(name: &str) -> Self {
        Self {
            measure: Measure {
                name: name.to_string(),
                label: name.to_string().into(),
                description: None,
                synonyms: vec![],
                data_type: DataType::Number,
                hidden: false,
                expr: name.to_string(),
                kind: MeasureKind::Simple(AggregationType::Sum),
                filter: None,
                spans: Default::default(),
            },
        }
    }

    pub fn label(mut self, label: &str) -> Self {
        self.measure.label = label.to_string().into();
        self
    }

    pub fn description(mut self, description: &str) -> Self {
        self.measure.description = Some(description.to_string());
        self
    }

    pub fn synonyms<I, S>(mut self, synonyms: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.measure.synonyms = synonyms.into_iter().map(Into::into).collect();
        self
    }

    pub fn data_type(mut self, data_type: DataType) -> Self {
        self.measure.data_type = data_type;
        self
    }

    pub fn hidden(mut self, hidden: bool) -> Self {
        self.measure.hidden = hidden;
        self
    }

    pub fn expr(mut self, expr: &str) -> Self {
        self.measure.expr = expr.to_string();
        self
    }

    pub fn aggregation_type(mut self, aggregation_type: AggregationType) -> Self {
        self.measure.kind = MeasureKind::Simple(aggregation_type);
        self
    }

    /// Mark this measure as derived.
    pub fn derived(mut self) -> Self {
        self.measure.kind = MeasureKind::Derived;
        self
    }

    pub fn filter(mut self, filter: &str) -> Self {
        self.measure.filter = Some(filter.to_string());
        self
    }

    /// Make this measure cumulative over `base`, which also becomes its `expr` as in SMDL.
    pub fn cumulative(mut self, base: &str, frame: crate::metadata::CumulativeFrame, time_dimension: &str) -> Self {
        self.measure.expr = base.to_string();
        self.measure.kind = MeasureKind::Cumulative(crate::metadata::CumulativeMeasure {
            base: base.to_string(),
            frame,
            time_dimension: time_dimension.to_string(),
        });
        self
    }

    /// Make this measure non-additive over `dimension`, keeping the aggregation set so far.
    pub fn non_additive(
        mut self,
        dimension: &str,
        window_choice: crate::metadata::WindowChoice,
        window_groupings: &[&str],
    ) -> Self {
        let aggregation = self.measure.aggregation_type().cloned().unwrap_or(AggregationType::Sum);
        self.measure.kind = MeasureKind::NonAdditive(crate::metadata::NonAdditiveMeasure {
            aggregation,
            dimension: dimension.to_string(),
            window_choice,
            window_groupings: window_groupings.iter().map(|name| name.to_string()).collect(),
        });
        self
    }

    pub fn build(self) -> Measure {
        self.measure
    }
}

// =============================================================================
// RelationshipBuilder
// =============================================================================

pub struct RelationshipBuilder {
    relationship: Relationship,
}

impl RelationshipBuilder {
    pub fn new(name: &str) -> Self {
        Self {
            relationship: Relationship {
                name: name.to_string(),
                label: None,
                join_type: JoinType::ManyToOne,
                expr: String::new(),
                from_entity: "".to_string(),
                to_entity: "".to_string(),
                spans: Default::default(),
            },
        }
    }

    pub fn join_type(mut self, join_type: JoinType) -> Self {
        self.relationship.join_type = join_type;
        self
    }

    pub fn expr(mut self, expr: &str) -> Self {
        self.relationship.expr = expr.to_string();
        self
    }

    pub fn from_entity(mut self, entity: &str) -> Self {
        self.relationship.from_entity = entity.to_string();
        self
    }

    pub fn to_entity(mut self, entity: &str) -> Self {
        self.relationship.to_entity = entity.to_string();
        self
    }

    pub fn build(self) -> Relationship {
        self.relationship
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entity_builder() {
        let entity = EntityBuilder::new("MyEntity")
            .label("My Label")
            .description("An example entity")
            .synonyms(["sales", "transactions"])
            .primary_key(["dim1", "dim2"])
            .dimension(DimensionBuilder::new("dim1").description("A test dimension").build())
            .dimension(DimensionBuilder::new("dim2").build())
            .measure(MeasureBuilder::new("measure1").description("A test measure").build())
            .relationship(RelationshipBuilder::new("rel1").expr("table1.id = table2.id").build())
            .build();

        assert_eq!(entity.name, "MyEntity");
        assert_eq!(entity.label.unwrap(), "My Label");
        assert_eq!(entity.description.unwrap(), "An example entity");
        assert_eq!(entity.synonyms, vec!["sales", "transactions"]);
        assert_eq!(entity.primary_key, vec!["dim1", "dim2"]);
        assert_eq!(entity.dimensions.len(), 2);
        assert_eq!(entity.measures.len(), 1);
        assert_eq!(entity.relationships.len(), 1);
    }

    #[test]
    fn test_entity_builder_schema_name() {
        let entity = EntityBuilder::new("orders")
            .schema_name("sales")
            .table_name("orders")
            .build();

        assert_eq!(entity.schema_name(), Some("sales"));
        assert_eq!(entity.table_name(), Some("orders"));
        assert_eq!(
            entity.source,
            Some(EntitySource::Table {
                schema_name: Some("sales".to_string()),
                table_name: "orders".to_string(),
            })
        );
    }

    #[test]
    fn test_entity_builder_schema_name_defaults_none() {
        let entity = EntityBuilder::new("orders").table_name("orders").build();
        assert_eq!(entity.schema_name(), None);
    }

    #[test]
    fn test_entity_builder_query_source() {
        let entity = EntityBuilder::new("recent_orders")
            .query("SELECT id FROM orders")
            .build();

        assert_eq!(
            entity.source,
            Some(EntitySource::Query("SELECT id FROM orders".to_string()))
        );
        assert_eq!(entity.table_name(), None);
        assert_eq!(entity.query(), Some("SELECT id FROM orders"));
    }

    #[test]
    fn test_entity_builder_without_backing_has_no_source() {
        let entity = EntityBuilder::new("orders").build();
        assert_eq!(entity.source, None);
    }

    #[test]
    fn test_dimension_builder() {
        let dimension = DimensionBuilder::new("dim2")
            .label("Dimension Label")
            .description("A detailed description")
            .synonyms(["geography", "territory"])
            .data_type(DataType::Number)
            .hidden(true)
            .expr("expr_here")
            .build();

        assert_eq!(dimension.name, "dim2");
        assert_eq!(dimension.label.unwrap(), "Dimension Label");
        assert_eq!(dimension.description.unwrap(), "A detailed description");
        assert_eq!(dimension.synonyms, vec!["geography", "territory"]);
        assert_eq!(dimension.data_type, DataType::Number);
        assert!(dimension.hidden);
        assert_eq!(dimension.expr, "expr_here");
    }

    #[test]
    fn test_measure_builder() {
        let measure = MeasureBuilder::new("measure2")
            .label("Measure Label")
            .description("A detailed description")
            .synonyms(["AOV", "average basket size"])
            .data_type(DataType::Boolean)
            .hidden(true)
            .expr("SUM(expr_here)")
            .aggregation_type(AggregationType::Sum)
            .build();

        assert_eq!(measure.name, "measure2");
        assert_eq!(measure.label.unwrap(), "Measure Label");
        assert_eq!(measure.description.unwrap(), "A detailed description");
        assert_eq!(measure.synonyms, vec!["AOV", "average basket size"]);
        assert_eq!(measure.data_type, DataType::Boolean);
        assert!(measure.hidden);
        assert_eq!(measure.expr, "SUM(expr_here)");
        assert_eq!(measure.kind, MeasureKind::Simple(AggregationType::Sum));
    }

    #[test]
    fn test_measure_builder_with_filter() {
        let measure = MeasureBuilder::new("completed_revenue")
            .expr("amount")
            .aggregation_type(AggregationType::Sum)
            .filter("status = 'completed'")
            .build();

        assert_eq!(measure.filter, Some("status = 'completed'".to_string()));
    }

    #[test]
    fn test_measure_builder_default_filter_is_none() {
        let measure = MeasureBuilder::new("revenue")
            .expr("amount")
            .aggregation_type(AggregationType::Sum)
            .build();

        assert_eq!(measure.filter, None);
        assert!(EntityBuilder::new("default_entity").build().synonyms.is_empty());
        assert!(DimensionBuilder::new("default_dimension").build().synonyms.is_empty());
        assert!(MeasureBuilder::new("default_measure").build().synonyms.is_empty());
    }

    #[test]
    fn test_relationship_builder() {
        let relationship = RelationshipBuilder::new("rel2")
            .join_type(JoinType::OneToMany)
            .expr("table1.id = table2.foreign_id")
            .from_entity("table1")
            .to_entity("table2")
            .build();

        assert_eq!(relationship.name, "rel2");
        assert_eq!(relationship.join_type, JoinType::OneToMany);
        assert_eq!(relationship.expr, "table1.id = table2.foreign_id");
    }
}
