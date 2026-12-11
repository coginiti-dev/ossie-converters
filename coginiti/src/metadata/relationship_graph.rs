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

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::metadata::types::{Entity, JoinType};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelationshipTraversal {
    Declared,
    Bidirectional,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RelationshipEdge {
    pub relationship_name: String,
    pub from_entity: String,
    pub to_entity: String,
    pub join_type: JoinType,
    pub expression: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RelationshipTraversalEdge {
    pub relationship_name: String,
    pub declared_from_entity: String,
    pub declared_to_entity: String,
    pub from_entity: String,
    pub to_entity: String,
    /// Cardinality normalized to the traversal direction.
    pub join_type: JoinType,
    pub expression: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RelationshipPath {
    pub edges: Vec<RelationshipTraversalEdge>,
}

impl RelationshipPath {
    pub fn entities(&self, start_entity: &str) -> Vec<String> {
        let mut entities = Vec::with_capacity(self.edges.len() + 1);
        entities.push(start_entity.to_string());
        entities.extend(self.edges.iter().map(|edge| edge.to_entity.clone()));
        entities
    }

    pub fn has_one_to_many_hop(&self) -> bool {
        self.edges.iter().any(|edge| edge.join_type == JoinType::OneToMany)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum PathResolution {
    Missing,
    Unique(RelationshipPath),
    Ambiguous(Vec<RelationshipPath>),
}

#[derive(Clone, Debug, Default)]
pub struct RelationshipGraph {
    entities: BTreeSet<String>,
    declared_edges: BTreeMap<String, Vec<RelationshipEdge>>,
}

impl RelationshipGraph {
    pub fn build(entities: &[Entity]) -> Self {
        let mut graph = Self {
            entities: entities.iter().map(|entity| entity.name.clone()).collect(),
            declared_edges: entities
                .iter()
                .map(|entity| (entity.name.clone(), Vec::new()))
                .collect(),
        };

        for entity in entities {
            for relationship in &entity.relationships {
                graph
                    .declared_edges
                    .entry(entity.name.clone())
                    .or_default()
                    .push(RelationshipEdge {
                        relationship_name: relationship.name.clone(),
                        from_entity: entity.name.clone(),
                        to_entity: relationship.to_entity.clone(),
                        join_type: relationship.join_type,
                        expression: relationship.expr.clone(),
                    });
            }
        }

        for edges in graph.declared_edges.values_mut() {
            edges.sort_by(|left, right| {
                left.to_entity
                    .cmp(&right.to_entity)
                    .then_with(|| left.relationship_name.cmp(&right.relationship_name))
            });
        }

        graph
    }

    pub fn contains_entity(&self, entity_name: &str) -> bool {
        self.entities.contains(entity_name)
    }

    pub fn declared_edges_from(&self, entity_name: &str) -> &[RelationshipEdge] {
        self.declared_edges
            .get(entity_name)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    pub fn declared_edges(&self) -> impl Iterator<Item = &RelationshipEdge> {
        self.declared_edges.values().flatten()
    }

    pub fn resolve_path(&self, from_entity: &str, to_entity: &str, traversal: RelationshipTraversal) -> PathResolution {
        self.resolve_path_filtered(from_entity, to_entity, traversal, |_| true)
    }

    pub fn resolve_path_within_entities(
        &self,
        from_entity: &str,
        to_entity: &str,
        traversal: RelationshipTraversal,
        allowed_entities: &BTreeSet<String>,
    ) -> PathResolution {
        self.resolve_path_filtered(from_entity, to_entity, traversal, |entity| {
            allowed_entities.contains(entity)
        })
    }

    fn resolve_path_filtered<F>(
        &self,
        from_entity: &str,
        to_entity: &str,
        traversal: RelationshipTraversal,
        entity_allowed: F,
    ) -> PathResolution
    where
        F: Fn(&str) -> bool,
    {
        if !self.contains_entity(from_entity) || !self.contains_entity(to_entity) {
            return PathResolution::Missing;
        }
        if !entity_allowed(from_entity) || !entity_allowed(to_entity) {
            return PathResolution::Missing;
        }
        if from_entity == to_entity {
            return PathResolution::Unique(RelationshipPath { edges: Vec::new() });
        }

        let adjacency = self.adjacency(traversal);
        let mut queue = VecDeque::from([(
            from_entity.to_string(),
            Vec::<RelationshipTraversalEdge>::new(),
            BTreeSet::from([from_entity.to_string()]),
        )]);
        let mut shortest_length = None;
        let mut shortest_paths = Vec::new();

        while let Some((current, path, visited)) = queue.pop_front() {
            if shortest_length.is_some_and(|length| path.len() >= length) {
                continue;
            }

            for edge in adjacency.get(&current).into_iter().flatten() {
                if !entity_allowed(&edge.to_entity) {
                    continue;
                }
                if visited.contains(&edge.to_entity) {
                    continue;
                }

                let mut next_path = path.clone();
                next_path.push(edge.clone());

                if edge.to_entity == to_entity {
                    shortest_length.get_or_insert(next_path.len());
                    if shortest_length == Some(next_path.len()) && !same_path_exists(&shortest_paths, &next_path) {
                        shortest_paths.push(RelationshipPath { edges: next_path });
                    }
                    continue;
                }

                if next_path.len() < shortest_length.unwrap_or(usize::MAX) {
                    let mut next_visited = visited.clone();
                    next_visited.insert(edge.to_entity.clone());
                    queue.push_back((edge.to_entity.clone(), next_path, next_visited));
                }
            }
        }

        match shortest_paths.len() {
            0 => PathResolution::Missing,
            1 => PathResolution::Unique(shortest_paths.pop().expect("one shortest path")),
            _ => PathResolution::Ambiguous(shortest_paths),
        }
    }

    pub fn infer_declared_root(&self, entities: &BTreeSet<String>) -> Option<String> {
        let mut first_reaching_candidate = None;

        for root_candidate in entities {
            let paths = entities
                .iter()
                .filter(|target| *target != root_candidate)
                .map(|target| self.resolve_path(root_candidate, target, RelationshipTraversal::Declared))
                .collect::<Vec<_>>();

            if paths.iter().any(|path| matches!(path, PathResolution::Missing)) {
                continue;
            }
            if paths
                .iter()
                .all(|path| matches!(path, PathResolution::Unique(path) if !path.has_one_to_many_hop()))
            {
                return Some(root_candidate.clone());
            }
            first_reaching_candidate.get_or_insert_with(|| root_candidate.clone());
        }

        first_reaching_candidate
    }

    fn adjacency(&self, traversal: RelationshipTraversal) -> BTreeMap<String, Vec<RelationshipTraversalEdge>> {
        let mut adjacency = self
            .entities
            .iter()
            .map(|entity| (entity.clone(), Vec::new()))
            .collect::<BTreeMap<_, _>>();

        for edge in self.declared_edges() {
            add_traversal_edge(&mut adjacency, traversal_edge(edge, false));
            if traversal == RelationshipTraversal::Bidirectional {
                add_traversal_edge(&mut adjacency, traversal_edge(edge, true));
            }
        }

        for edges in adjacency.values_mut() {
            edges.sort_by(|left, right| {
                left.to_entity
                    .cmp(&right.to_entity)
                    .then_with(|| join_type_rank(left.join_type).cmp(&join_type_rank(right.join_type)))
                    .then_with(|| left.relationship_name.cmp(&right.relationship_name))
            });
            dedup_compatible_reciprocal_edges(edges, traversal);
        }

        adjacency
    }
}

fn traversal_edge(edge: &RelationshipEdge, reversed: bool) -> RelationshipTraversalEdge {
    let (from_entity, to_entity, join_type) = if reversed {
        (
            edge.to_entity.clone(),
            edge.from_entity.clone(),
            reverse_join_type(edge.join_type),
        )
    } else {
        (edge.from_entity.clone(), edge.to_entity.clone(), edge.join_type)
    };

    RelationshipTraversalEdge {
        relationship_name: edge.relationship_name.clone(),
        declared_from_entity: edge.from_entity.clone(),
        declared_to_entity: edge.to_entity.clone(),
        from_entity,
        to_entity,
        join_type,
        expression: edge.expression.clone(),
    }
}

fn add_traversal_edge(
    adjacency: &mut BTreeMap<String, Vec<RelationshipTraversalEdge>>,
    edge: RelationshipTraversalEdge,
) {
    adjacency.entry(edge.from_entity.clone()).or_default().push(edge);
}

fn same_path_exists(paths: &[RelationshipPath], candidate: &[RelationshipTraversalEdge]) -> bool {
    paths.iter().any(|path| {
        path.edges.len() == candidate.len()
            && path
                .edges
                .iter()
                .zip(candidate)
                .all(|(left, right)| same_traversal_edge_identity(left, right))
    })
}

fn same_traversal_edge_identity(left: &RelationshipTraversalEdge, right: &RelationshipTraversalEdge) -> bool {
    left.relationship_name == right.relationship_name
        && left.declared_from_entity == right.declared_from_entity
        && left.declared_to_entity == right.declared_to_entity
        && left.from_entity == right.from_entity
        && left.to_entity == right.to_entity
        && left.join_type == right.join_type
}

fn dedup_compatible_reciprocal_edges(edges: &mut Vec<RelationshipTraversalEdge>, traversal: RelationshipTraversal) {
    if traversal == RelationshipTraversal::Declared {
        return;
    }

    let original = std::mem::take(edges);
    let mut consumed = vec![false; original.len()];
    let mut deduped = Vec::with_capacity(original.len());

    for index in 0..original.len() {
        if consumed[index] {
            continue;
        }
        consumed[index] = true;

        if let Some(match_index) = ((index + 1)..original.len()).find(|candidate| {
            !consumed[*candidate] && compatible_reciprocal_edge(&original[index], &original[*candidate])
        }) {
            consumed[match_index] = true;
            deduped.push(preferred_reciprocal_edge(&original[index], &original[match_index]));
        } else {
            deduped.push(original[index].clone());
        }
    }

    *edges = deduped;
}

fn compatible_reciprocal_edge(left: &RelationshipTraversalEdge, right: &RelationshipTraversalEdge) -> bool {
    left.from_entity == right.from_entity
        && left.to_entity == right.to_entity
        && left.join_type == right.join_type
        && left.declared_from_entity == right.declared_to_entity
        && left.declared_to_entity == right.declared_from_entity
}

fn preferred_reciprocal_edge(
    left: &RelationshipTraversalEdge,
    right: &RelationshipTraversalEdge,
) -> RelationshipTraversalEdge {
    if is_direct_traversal_edge(right) && !is_direct_traversal_edge(left) {
        right.clone()
    } else {
        left.clone()
    }
}

fn is_direct_traversal_edge(edge: &RelationshipTraversalEdge) -> bool {
    edge.declared_from_entity == edge.from_entity && edge.declared_to_entity == edge.to_entity
}

pub fn reverse_join_type(join_type: JoinType) -> JoinType {
    match join_type {
        JoinType::OneToOne => JoinType::OneToOne,
        JoinType::OneToMany => JoinType::ManyToOne,
        JoinType::ManyToOne => JoinType::OneToMany,
    }
}

fn join_type_rank(join_type: JoinType) -> u8 {
    match join_type {
        JoinType::OneToOne => 0,
        JoinType::ManyToOne => 1,
        JoinType::OneToMany => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::{EntityBuilder, MetadataBuilder, RelationshipBuilder};

    fn relationship(
        name: &str,
        from_entity: &str,
        to_entity: &str,
        join_type: JoinType,
    ) -> crate::metadata::Relationship {
        RelationshipBuilder::new(name)
            .from_entity(from_entity)
            .to_entity(to_entity)
            .join_type(join_type)
            .expr(&format!("{}.id = {}.id", from_entity, to_entity))
            .build()
    }

    #[test]
    fn resolves_declared_multi_hop_path_with_typed_edges() {
        let metadata = MetadataBuilder::new()
            .entity(
                EntityBuilder::new("sales_detail")
                    .relationship(relationship(
                        "sales_detail_to_sales_header",
                        "sales_detail",
                        "sales_header",
                        JoinType::ManyToOne,
                    ))
                    .build(),
            )
            .entity(
                EntityBuilder::new("sales_header")
                    .relationship(relationship(
                        "sales_header_to_persona",
                        "sales_header",
                        "dim_persona",
                        JoinType::ManyToOne,
                    ))
                    .build(),
            )
            .entity(EntityBuilder::new("dim_persona").build())
            .build();

        let PathResolution::Unique(path) =
            metadata
                .relationship_graph
                .resolve_path("sales_detail", "dim_persona", RelationshipTraversal::Declared)
        else {
            panic!("expected unique path");
        };

        assert_eq!(
            path.entities("sales_detail"),
            vec!["sales_detail", "sales_header", "dim_persona"]
        );
        assert_eq!(path.edges[0].join_type, JoinType::ManyToOne);
        assert_eq!(path.edges[0].relationship_name, "sales_detail_to_sales_header");
    }

    #[test]
    fn bidirectional_path_reverses_cardinality() {
        let metadata = MetadataBuilder::new()
            .entity(
                EntityBuilder::new("sales_detail")
                    .relationship(relationship(
                        "sales_detail_to_sales_header",
                        "sales_detail",
                        "sales_header",
                        JoinType::ManyToOne,
                    ))
                    .build(),
            )
            .entity(EntityBuilder::new("sales_header").build())
            .build();

        let PathResolution::Unique(path) = metadata.relationship_graph.resolve_path(
            "sales_header",
            "sales_detail",
            RelationshipTraversal::Bidirectional,
        ) else {
            panic!("expected unique path");
        };

        assert_eq!(path.edges[0].join_type, JoinType::OneToMany);
        assert_eq!(path.edges[0].from_entity, "sales_header");
        assert_eq!(path.edges[0].to_entity, "sales_detail");
    }

    #[test]
    fn reports_ambiguous_shortest_paths() {
        let metadata = MetadataBuilder::new()
            .entity(
                EntityBuilder::new("a")
                    .relationship(relationship("a_to_b", "a", "b", JoinType::ManyToOne))
                    .relationship(relationship("a_to_c", "a", "c", JoinType::ManyToOne))
                    .build(),
            )
            .entity(
                EntityBuilder::new("b")
                    .relationship(relationship("b_to_d", "b", "d", JoinType::ManyToOne))
                    .build(),
            )
            .entity(
                EntityBuilder::new("c")
                    .relationship(relationship("c_to_d", "c", "d", JoinType::ManyToOne))
                    .build(),
            )
            .entity(EntityBuilder::new("d").build())
            .build();

        let PathResolution::Ambiguous(paths) =
            metadata
                .relationship_graph
                .resolve_path("a", "d", RelationshipTraversal::Declared)
        else {
            panic!("expected ambiguous paths");
        };

        assert_eq!(paths.len(), 2);
        assert_eq!(paths[0].entities("a"), vec!["a", "b", "d"]);
        assert_eq!(paths[1].entities("a"), vec!["a", "c", "d"]);
    }

    #[test]
    fn reports_ambiguous_shortest_paths_after_multiple_hops() {
        let metadata = MetadataBuilder::new()
            .entity(
                EntityBuilder::new("a")
                    .relationship(relationship("a_to_b", "a", "b", JoinType::ManyToOne))
                    .relationship(relationship("a_to_c", "a", "c", JoinType::ManyToOne))
                    .build(),
            )
            .entity(
                EntityBuilder::new("b")
                    .relationship(relationship("b_to_d", "b", "d", JoinType::ManyToOne))
                    .build(),
            )
            .entity(
                EntityBuilder::new("c")
                    .relationship(relationship("c_to_e", "c", "e", JoinType::ManyToOne))
                    .build(),
            )
            .entity(
                EntityBuilder::new("d")
                    .relationship(relationship("d_to_f", "d", "f", JoinType::ManyToOne))
                    .build(),
            )
            .entity(
                EntityBuilder::new("e")
                    .relationship(relationship("e_to_f", "e", "f", JoinType::ManyToOne))
                    .build(),
            )
            .entity(EntityBuilder::new("f").build())
            .build();

        let PathResolution::Ambiguous(paths) =
            metadata
                .relationship_graph
                .resolve_path("a", "f", RelationshipTraversal::Declared)
        else {
            panic!("expected ambiguous paths");
        };

        assert_eq!(paths.len(), 2);
        assert_eq!(paths[0].entities("a"), vec!["a", "b", "d", "f"]);
        assert_eq!(paths[1].entities("a"), vec!["a", "c", "e", "f"]);
    }

    #[test]
    fn reciprocal_declarations_do_not_create_parallel_paths() {
        let metadata = MetadataBuilder::new()
            .entity(
                EntityBuilder::new("sales_header")
                    .relationship(relationship(
                        "sales_header_to_sales_detail",
                        "sales_header",
                        "sales_detail",
                        JoinType::OneToMany,
                    ))
                    .build(),
            )
            .entity(
                EntityBuilder::new("sales_detail")
                    .relationship(relationship(
                        "sales_detail_to_sales_header",
                        "sales_detail",
                        "sales_header",
                        JoinType::ManyToOne,
                    ))
                    .build(),
            )
            .build();

        let PathResolution::Unique(path) = metadata.relationship_graph.resolve_path(
            "sales_header",
            "sales_detail",
            RelationshipTraversal::Bidirectional,
        ) else {
            panic!("expected unique path");
        };

        assert_eq!(path.edges.len(), 1);
        assert_eq!(path.edges[0].join_type, JoinType::OneToMany);
        assert_eq!(path.edges[0].relationship_name, "sales_header_to_sales_detail");
    }

    #[test]
    fn reciprocal_dedup_consumes_parallel_matches_one_to_one() {
        let metadata = MetadataBuilder::new()
            .entity(
                EntityBuilder::new("orders")
                    .relationship(relationship(
                        "orders_to_billing_date",
                        "orders",
                        "dim_date",
                        JoinType::ManyToOne,
                    ))
                    .relationship(relationship(
                        "orders_to_shipping_date",
                        "orders",
                        "dim_date",
                        JoinType::ManyToOne,
                    ))
                    .build(),
            )
            .entity(
                EntityBuilder::new("dim_date")
                    .relationship(relationship(
                        "aaa_dim_date_to_orders",
                        "dim_date",
                        "orders",
                        JoinType::OneToMany,
                    ))
                    .build(),
            )
            .build();

        let PathResolution::Ambiguous(paths) =
            metadata
                .relationship_graph
                .resolve_path("orders", "dim_date", RelationshipTraversal::Bidirectional)
        else {
            panic!("expected extra parallel relationship to remain ambiguous");
        };

        assert_eq!(paths.len(), 2);
        assert!(paths
            .iter()
            .all(|path| path.entities("orders") == vec!["orders", "dim_date"]));
        assert_eq!(
            paths
                .iter()
                .map(|path| path.edges[0].relationship_name.as_str())
                .collect::<Vec<_>>(),
            vec!["orders_to_billing_date", "orders_to_shipping_date"]
        );
    }

    #[test]
    fn bidirectional_paths_preserve_conflicting_cardinalities() {
        let metadata = MetadataBuilder::new()
            .entity(
                EntityBuilder::new("sales_header")
                    .relationship(relationship(
                        "sales_header_to_sales_detail",
                        "sales_header",
                        "sales_detail",
                        JoinType::OneToMany,
                    ))
                    .build(),
            )
            .entity(
                EntityBuilder::new("sales_detail")
                    .relationship(relationship(
                        "sales_detail_to_sales_header",
                        "sales_detail",
                        "sales_header",
                        JoinType::OneToOne,
                    ))
                    .build(),
            )
            .build();

        let PathResolution::Ambiguous(paths) = metadata.relationship_graph.resolve_path(
            "sales_header",
            "sales_detail",
            RelationshipTraversal::Bidirectional,
        ) else {
            panic!("expected conflicting cardinalities to be ambiguous");
        };

        assert_eq!(paths.len(), 2);
        assert_eq!(paths[0].edges[0].join_type, JoinType::OneToOne);
        assert_eq!(paths[1].edges[0].join_type, JoinType::OneToMany);
    }

    #[test]
    fn resolves_path_within_allowed_entities() {
        let metadata = MetadataBuilder::new()
            .entity(
                EntityBuilder::new("order_item")
                    .relationship(relationship(
                        "order_item_to_order",
                        "order_item",
                        "order",
                        JoinType::ManyToOne,
                    ))
                    .build(),
            )
            .entity(
                EntityBuilder::new("order")
                    .relationship(relationship(
                        "order_to_customer",
                        "order",
                        "customer",
                        JoinType::ManyToOne,
                    ))
                    .build(),
            )
            .entity(EntityBuilder::new("customer").build())
            .build();

        let allowed = BTreeSet::from(["order_item".to_string(), "order".to_string(), "customer".to_string()]);
        let PathResolution::Unique(path) = metadata.relationship_graph.resolve_path_within_entities(
            "order_item",
            "customer",
            RelationshipTraversal::Declared,
            &allowed,
        ) else {
            panic!("expected unique path");
        };

        assert_eq!(path.entities("order_item"), vec!["order_item", "order", "customer"]);
        assert!(!path.has_one_to_many_hop());
    }

    #[test]
    fn resolve_path_within_entities_rejects_unlisted_intermediate() {
        let metadata = MetadataBuilder::new()
            .entity(
                EntityBuilder::new("order_item")
                    .relationship(relationship(
                        "order_item_to_order",
                        "order_item",
                        "order",
                        JoinType::ManyToOne,
                    ))
                    .build(),
            )
            .entity(
                EntityBuilder::new("order")
                    .relationship(relationship(
                        "order_to_customer",
                        "order",
                        "customer",
                        JoinType::ManyToOne,
                    ))
                    .build(),
            )
            .entity(EntityBuilder::new("customer").build())
            .build();

        let allowed = BTreeSet::from(["order_item".to_string(), "customer".to_string()]);

        assert_eq!(
            metadata.relationship_graph.resolve_path_within_entities(
                "order_item",
                "customer",
                RelationshipTraversal::Declared,
                &allowed,
            ),
            PathResolution::Missing
        );
    }

    #[test]
    fn resolve_path_within_entities_preserves_ambiguous_paths() {
        let metadata = MetadataBuilder::new()
            .entity(
                EntityBuilder::new("a")
                    .relationship(relationship("a_to_b", "a", "b", JoinType::ManyToOne))
                    .relationship(relationship("a_to_c", "a", "c", JoinType::ManyToOne))
                    .build(),
            )
            .entity(
                EntityBuilder::new("b")
                    .relationship(relationship("b_to_d", "b", "d", JoinType::ManyToOne))
                    .build(),
            )
            .entity(
                EntityBuilder::new("c")
                    .relationship(relationship("c_to_d", "c", "d", JoinType::ManyToOne))
                    .build(),
            )
            .entity(EntityBuilder::new("d").build())
            .build();
        let allowed = BTreeSet::from(["a".to_string(), "b".to_string(), "c".to_string(), "d".to_string()]);

        let PathResolution::Ambiguous(paths) = metadata.relationship_graph.resolve_path_within_entities(
            "a",
            "d",
            RelationshipTraversal::Declared,
            &allowed,
        ) else {
            panic!("expected ambiguous paths");
        };

        assert_eq!(paths[0].entities("a"), vec!["a", "b", "d"]);
        assert_eq!(paths[1].entities("a"), vec!["a", "c", "d"]);
    }

    #[test]
    fn resolve_path_within_entities_preserves_parallel_relationship_ambiguity() {
        let metadata = MetadataBuilder::new()
            .entity(
                EntityBuilder::new("orders")
                    .relationship(relationship(
                        "orders_to_billing_date",
                        "orders",
                        "dim_date",
                        JoinType::ManyToOne,
                    ))
                    .relationship(relationship(
                        "orders_to_shipping_date",
                        "orders",
                        "dim_date",
                        JoinType::ManyToOne,
                    ))
                    .build(),
            )
            .entity(EntityBuilder::new("dim_date").build())
            .build();
        let allowed = BTreeSet::from(["orders".to_string(), "dim_date".to_string()]);

        let PathResolution::Ambiguous(paths) = metadata.relationship_graph.resolve_path_within_entities(
            "orders",
            "dim_date",
            RelationshipTraversal::Declared,
            &allowed,
        ) else {
            panic!("expected parallel relationships to be ambiguous");
        };

        assert_eq!(paths.len(), 2);
        assert!(paths
            .iter()
            .all(|path| path.entities("orders") == vec!["orders", "dim_date"]));
        assert_eq!(
            paths
                .iter()
                .map(|path| path.edges[0].relationship_name.as_str())
                .collect::<Vec<_>>(),
            vec!["orders_to_billing_date", "orders_to_shipping_date"]
        );
    }

    #[test]
    fn relationship_path_detects_one_to_many_hop() {
        let metadata = MetadataBuilder::new()
            .entity(
                EntityBuilder::new("order")
                    .relationship(relationship(
                        "order_to_items",
                        "order",
                        "order_item",
                        JoinType::OneToMany,
                    ))
                    .build(),
            )
            .entity(EntityBuilder::new("order_item").build())
            .build();

        let PathResolution::Unique(path) =
            metadata
                .relationship_graph
                .resolve_path("order", "order_item", RelationshipTraversal::Declared)
        else {
            panic!("expected unique path");
        };

        assert!(path.has_one_to_many_hop());
    }

    #[test]
    fn infers_declared_relationship_root() {
        let metadata = MetadataBuilder::new()
            .entity(
                EntityBuilder::new("order_item")
                    .relationship(relationship(
                        "order_item_to_order",
                        "order_item",
                        "order",
                        JoinType::ManyToOne,
                    ))
                    .relationship(relationship(
                        "order_item_to_product",
                        "order_item",
                        "product",
                        JoinType::ManyToOne,
                    ))
                    .build(),
            )
            .entity(
                EntityBuilder::new("order")
                    .relationship(relationship(
                        "order_to_customer",
                        "order",
                        "customer",
                        JoinType::ManyToOne,
                    ))
                    .build(),
            )
            .entity(EntityBuilder::new("customer").build())
            .entity(EntityBuilder::new("product").build())
            .build();

        assert_eq!(
            metadata.relationship_graph.infer_declared_root(&BTreeSet::from([
                "order_item".to_string(),
                "order".to_string(),
                "customer".to_string(),
                "product".to_string(),
            ])),
            Some("order_item".to_string())
        );
        assert_eq!(
            metadata
                .relationship_graph
                .infer_declared_root(&BTreeSet::from(["order".to_string(), "customer".to_string()])),
            Some("order".to_string())
        );
        assert_eq!(
            metadata
                .relationship_graph
                .infer_declared_root(&BTreeSet::from(["product".to_string()])),
            Some("product".to_string())
        );
        assert_eq!(
            metadata.relationship_graph.infer_declared_root(&BTreeSet::from([
                "order".to_string(),
                "customer".to_string(),
                "product".to_string(),
            ])),
            None
        );
    }

    #[test]
    fn prefers_declared_root_without_one_to_many_hop() {
        let metadata = MetadataBuilder::new()
            .entity(
                EntityBuilder::new("sale_return_fact")
                    .relationship(relationship(
                        "sales_to_business_unit",
                        "sale_return_fact",
                        "business_unit_dimension",
                        JoinType::ManyToOne,
                    ))
                    .relationship(relationship(
                        "sales_to_date",
                        "sale_return_fact",
                        "date_dimension",
                        JoinType::ManyToOne,
                    ))
                    .relationship(relationship(
                        "sales_to_zz_date",
                        "sale_return_fact",
                        "zz_date_dimension",
                        JoinType::ManyToOne,
                    ))
                    .build(),
            )
            .entity(
                EntityBuilder::new("date_dimension")
                    .relationship(relationship(
                        "date_to_sales",
                        "date_dimension",
                        "sale_return_fact",
                        JoinType::OneToMany,
                    ))
                    .relationship(relationship(
                        "date_to_forecast",
                        "date_dimension",
                        "sale_forecast",
                        JoinType::OneToMany,
                    ))
                    .build(),
            )
            .entity(
                EntityBuilder::new("zz_date_dimension")
                    .relationship(relationship(
                        "zz_date_to_sales",
                        "zz_date_dimension",
                        "sale_return_fact",
                        JoinType::OneToMany,
                    ))
                    .build(),
            )
            .entity(EntityBuilder::new("business_unit_dimension").build())
            .entity(EntityBuilder::new("sale_forecast").build())
            .build();

        let cases: [(&[&str], &str); 4] = [
            (&["date_dimension", "sale_return_fact"], "sale_return_fact"),
            (
                &["business_unit_dimension", "date_dimension", "sale_return_fact"],
                "sale_return_fact",
            ),
            (&["sale_return_fact", "zz_date_dimension"], "sale_return_fact"),
            (&["date_dimension", "sale_forecast"], "date_dimension"),
        ];

        for (entities, expected_root) in cases {
            let entities = entities
                .iter()
                .map(|entity| entity.to_string())
                .collect::<BTreeSet<_>>();
            assert_eq!(
                metadata.relationship_graph.infer_declared_root(&entities),
                Some(expected_root.to_string()),
                "entities: {entities:?}"
            );
        }
    }
}
