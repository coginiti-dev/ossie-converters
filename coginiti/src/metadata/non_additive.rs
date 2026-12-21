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

//! Resolves a measure's `non_additive` block against its entity.

use crate::metadata::{AggregationType, DataType, Dimension, NonAdditiveMeasure, SmdlNonAdditive, Span, Spanned};

/// Resolves `block` for a measure that applies `aggregation`. The block's `dimension` defaults to
/// the entity's `time_dimension`. An error is the span it points at and its message.
pub(crate) fn resolve_non_additive(
    block: &SmdlNonAdditive,
    aggregation: AggregationType,
    entity_time_dimension: Option<&Spanned<String>>,
    dimensions: &[Dimension],
) -> Result<NonAdditiveMeasure, (Span, String)> {
    let find_dimension = |name: &str| dimensions.iter().find(|dimension| dimension.name == name);

    let Some(dimension) = block.dimension.as_ref().or(entity_time_dimension) else {
        return Err((
            block.def_span,
            "add dimension to non_additive or time_dimension to its entity".to_string(),
        ));
    };
    let Some(date) = find_dimension(&dimension.value) else {
        return Err((
            dimension.span,
            format!("non_additive dimension '{}' is not a dimension", dimension.value),
        ));
    };
    if !matches!(date.data_type, DataType::Date | DataType::Datetime) {
        return Err((
            dimension.span,
            format!(
                "non_additive dimension '{}' must have type date or datetime",
                dimension.value
            ),
        ));
    }

    let Some(choice) = &block.window_choice else {
        return Err((
            block.def_span,
            "non_additive needs window_choice \"first\" or \"last\"".to_string(),
        ));
    };
    let window_choice = choice
        .value
        .parse()
        .map_err(|reason: &str| (choice.span, reason.to_string()))?;

    let mut window_groupings: Vec<String> = Vec::new();
    for grouping in &block.window_groupings {
        let name = &grouping.value;
        let problem = if find_dimension(name).is_none() {
            Some(format!("window_groupings '{name}' is not a dimension"))
        } else if *name == dimension.value {
            Some(format!(
                "window_groupings cannot include the non_additive dimension '{name}'"
            ))
        } else if window_groupings.contains(name) {
            Some(format!("window_groupings lists '{name}' twice"))
        } else {
            None
        };
        if let Some(message) = problem {
            return Err((grouping.span, message));
        }
        window_groupings.push(name.clone());
    }

    Ok(NonAdditiveMeasure {
        aggregation,
        dimension: dimension.value.clone(),
        window_choice,
        window_groupings,
    })
}
