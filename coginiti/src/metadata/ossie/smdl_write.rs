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

//! Generation of `.smdl` file text.
//!
//! The importer builds these span-free output structures and this module
//! renders them through the same HCL implementation the smdl parser uses
//! (`hcl-rs`), so quoting and escaping are round-trip consistent by
//! construction.

use hcl::{Block, Body, Expression};

/// One entity destined for a generated `.smdl` file.
#[derive(Debug, Clone, Default)]
pub struct EntityOut {
    pub name: String,
    pub schema_name: Option<String>,
    pub table_name: Option<String>,
    pub query: Option<String>,
    pub csl_package: Option<String>,
    pub csl_block: Option<String>,
    pub label: Option<String>,
    pub description: Option<String>,
    pub synonyms: Vec<String>,
    pub primary_key: Vec<String>,
    pub dimensions: Vec<DimensionOut>,
    pub measures: Vec<MeasureOut>,
    pub relationships: Vec<RelationshipOut>,
}

#[derive(Debug, Clone, Default)]
pub struct DimensionOut {
    pub name: String,
    pub label: Option<String>,
    pub data_type: String,
    pub expr: String,
    pub description: Option<String>,
    pub synonyms: Vec<String>,
    pub hidden: bool,
}

#[derive(Debug, Clone, Default)]
pub struct MeasureOut {
    pub name: String,
    pub label: Option<String>,
    pub data_type: String,
    pub expr: String,
    pub aggregation_type: Option<String>,
    pub filter: Option<String>,
    /// Cumulative measures: the frame, `window` or `grain_to_date`, and the time dimension.
    pub window: Option<String>,
    pub grain_to_date: Option<String>,
    pub time_dimension: Option<String>,
    pub non_additive: Option<NonAdditiveOut>,
    pub description: Option<String>,
    pub synonyms: Vec<String>,
    pub hidden: bool,
}

/// A measure's `non_additive` block.
#[derive(Debug, Clone, Default)]
pub struct NonAdditiveOut {
    pub dimension: String,
    pub window_choice: String,
    pub window_groupings: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RelationshipOut {
    pub name: String,
    pub label: Option<String>,
    pub join_type: String,
    pub expr: String,
}

/// Render one `.smdl` file containing a single entity.
pub fn render_entity(entity: &EntityOut) -> String {
    let mut block = Block::builder("entity").add_label(entity.name.as_str());

    if let Some(schema_name) = &entity.schema_name {
        block = block.add_attribute(("schema_name", schema_name.as_str()));
    }
    if let Some(table_name) = &entity.table_name {
        block = block.add_attribute(("table_name", table_name.as_str()));
    }
    if let Some(query) = &entity.query {
        block = block.add_attribute(("query", query.as_str()));
    }
    if let Some(csl_package) = &entity.csl_package {
        block = block.add_attribute(("csl_package", csl_package.as_str()));
    }
    if let Some(csl_block) = &entity.csl_block {
        block = block.add_attribute(("csl_block", csl_block.as_str()));
    }
    if !entity.primary_key.is_empty() {
        block = block.add_attribute(("primary_key", string_list(&entity.primary_key)));
    }
    if let Some(label) = &entity.label {
        block = block.add_attribute(("label", label.as_str()));
    }
    if let Some(description) = &entity.description {
        block = block.add_attribute(("description", description.as_str()));
    }
    if !entity.synonyms.is_empty() {
        block = block.add_attribute(("synonyms", string_list(&entity.synonyms)));
    }

    for dimension in &entity.dimensions {
        block = block.add_block(render_dimension(dimension));
    }
    for measure in &entity.measures {
        block = block.add_block(render_measure(measure));
    }
    for relationship in &entity.relationships {
        block = block.add_block(render_relationship(relationship));
    }

    let body = Body::builder().add_block(block.build()).build();
    hcl::to_string(&body).expect("serializing a built HCL body cannot fail")
}

fn render_dimension(dimension: &DimensionOut) -> Block {
    let mut block = Block::builder("dimension").add_label(dimension.name.as_str());
    if let Some(label) = &dimension.label {
        block = block.add_attribute(("label", label.as_str()));
    }
    block = block.add_attribute(("type", dimension.data_type.as_str()));
    if let Some(description) = &dimension.description {
        block = block.add_attribute(("description", description.as_str()));
    }
    if !dimension.synonyms.is_empty() {
        block = block.add_attribute(("synonyms", string_list(&dimension.synonyms)));
    }
    block = block.add_attribute(("expr", dimension.expr.as_str()));
    if dimension.hidden {
        block = block.add_attribute(("hidden", true));
    }
    block.build()
}

fn render_measure(measure: &MeasureOut) -> Block {
    let mut block = Block::builder("measure").add_label(measure.name.as_str());
    if let Some(label) = &measure.label {
        block = block.add_attribute(("label", label.as_str()));
    }
    block = block.add_attribute(("type", measure.data_type.as_str()));
    if let Some(aggregation_type) = &measure.aggregation_type {
        block = block.add_attribute(("aggregation_type", aggregation_type.as_str()));
    }
    if let Some(description) = &measure.description {
        block = block.add_attribute(("description", description.as_str()));
    }
    if !measure.synonyms.is_empty() {
        block = block.add_attribute(("synonyms", string_list(&measure.synonyms)));
    }
    block = block.add_attribute(("expr", measure.expr.as_str()));
    if let Some(filter) = &measure.filter {
        block = block.add_attribute(("filter", filter.as_str()));
    }
    if let Some(window) = &measure.window {
        block = block.add_attribute(("window", window.as_str()));
    }
    if let Some(grain_to_date) = &measure.grain_to_date {
        block = block.add_attribute(("grain_to_date", grain_to_date.as_str()));
    }
    if let Some(time_dimension) = &measure.time_dimension {
        block = block.add_attribute(("time_dimension", time_dimension.as_str()));
    }
    if measure.hidden {
        block = block.add_attribute(("hidden", true));
    }
    if let Some(non_additive) = &measure.non_additive {
        block = block.add_block(render_non_additive(non_additive));
    }
    block.build()
}

fn render_non_additive(non_additive: &NonAdditiveOut) -> Block {
    let mut block = Block::builder("non_additive")
        .add_attribute(("dimension", non_additive.dimension.as_str()))
        .add_attribute(("window_choice", non_additive.window_choice.as_str()));
    if !non_additive.window_groupings.is_empty() {
        block = block.add_attribute(("window_groupings", string_list(&non_additive.window_groupings)));
    }
    block.build()
}

fn render_relationship(relationship: &RelationshipOut) -> Block {
    let mut block = Block::builder("relationship").add_label(relationship.name.as_str());
    if let Some(label) = &relationship.label {
        block = block.add_attribute(("label", label.as_str()));
    }
    block = block
        .add_attribute(("type", relationship.join_type.as_str()))
        .add_attribute(("expr", relationship.expr.as_str()));
    block.build()
}

fn string_list(values: &[String]) -> Expression {
    Expression::Array(values.iter().map(|v| Expression::from(v.as_str())).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::SmdlFile;

    #[test]
    fn rendered_entity_parses_back() {
        let entity = EntityOut {
            name: "orders".into(),
            schema_name: Some("public".into()),
            table_name: Some("orders".into()),
            label: Some("Orders".into()),
            description: Some("Order \"transactions\"\nwith a newline".into()),
            synonyms: vec!["purchases".into()],
            primary_key: vec!["order_id".into()],
            dimensions: vec![DimensionOut {
                name: "order_id".into(),
                data_type: "integer".into(),
                expr: "order_id".into(),
                hidden: true,
                ..Default::default()
            }],
            measures: vec![
                MeasureOut {
                    name: "total".into(),
                    data_type: "decimal".into(),
                    expr: "amount".into(),
                    aggregation_type: Some("sum".into()),
                    filter: Some("amount > 0".into()),
                    ..Default::default()
                },
                MeasureOut {
                    name: "total_7d".into(),
                    data_type: "decimal".into(),
                    expr: "total".into(),
                    window: Some("7 days".into()),
                    time_dimension: Some("order_date".into()),
                    ..Default::default()
                },
                MeasureOut {
                    name: "last_total".into(),
                    data_type: "decimal".into(),
                    expr: "amount".into(),
                    aggregation_type: Some("sum".into()),
                    non_additive: Some(NonAdditiveOut {
                        dimension: "order_date".into(),
                        window_choice: "last".into(),
                        window_groupings: vec!["order_id".into()],
                    }),
                    ..Default::default()
                },
            ],
            relationships: vec![RelationshipOut {
                name: "customer".into(),
                join_type: "many_to_one".into(),
                expr: "orders.customer_id = customers.id".into(),
                ..Default::default()
            }],
            ..Default::default()
        };

        let text = render_entity(&entity);
        let parsed = SmdlFile::parse_standalone(&text).expect("generated smdl must parse");
        let parsed_entity = parsed.entities.get("orders").expect("entity present");

        assert_eq!(parsed_entity.schema_name.as_ref().unwrap().value, "public");
        assert_eq!(parsed_entity.table_name.as_ref().unwrap().value, "orders");
        assert_eq!(
            parsed_entity.description.as_ref().unwrap().value,
            "Order \"transactions\"\nwith a newline"
        );
        assert_eq!(parsed_entity.primary_key[0].value, "order_id");
        assert_eq!(parsed_entity.synonyms[0].value, "purchases");
        let dim = parsed_entity.dimensions.get("order_id").unwrap();
        assert_eq!(dim.data_type.value, "integer");
        assert_eq!(dim.hidden.as_ref().unwrap().value, true);
        let measure = parsed_entity.measures.get("total").unwrap();
        assert_eq!(measure.aggregation_type.as_ref().unwrap().value, "sum");
        assert_eq!(measure.filter.as_ref().unwrap().value, "amount > 0");
        let rolling = parsed_entity.measures.get("total_7d").unwrap();
        assert_eq!(rolling.window.as_ref().unwrap().value, "7 days");
        assert_eq!(rolling.time_dimension.as_ref().unwrap().value, "order_date");
        let last = parsed_entity.measures.get("last_total").unwrap();
        let block = last.non_additive.as_ref().expect("non_additive block");
        assert_eq!(block.dimension.as_ref().unwrap().value, "order_date");
        assert_eq!(block.window_choice.as_ref().unwrap().value, "last");
        assert_eq!(block.window_groupings[0].value, "order_id");
        let relationship = parsed_entity.relationships.get("customer").unwrap();
        assert_eq!(relationship.join_type.value, "many_to_one");
    }

    #[test]
    fn query_entity_renders() {
        let entity = EntityOut {
            name: "daily".into(),
            query: Some("SELECT day, SUM(x) AS x\nFROM t\nGROUP BY day".into()),
            dimensions: vec![DimensionOut {
                name: "day".into(),
                data_type: "date".into(),
                expr: "day".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let text = render_entity(&entity);
        let parsed = SmdlFile::parse_standalone(&text).expect("generated smdl must parse");
        let parsed_entity = parsed.entities.get("daily").unwrap();
        assert!(parsed_entity.query.as_ref().unwrap().value.contains("GROUP BY day"));
    }
}
