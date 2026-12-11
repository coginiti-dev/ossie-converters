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

/// Errors of model lookups on [`crate::metadata::Metadata`].
#[derive(Debug, thiserror::Error)]
pub enum SemanticError {
    #[error("Entity '{0}' not found in metadata")]
    EntityNotFound(String),

    #[error("Field '{field}' not found in entity '{entity}'")]
    FieldNotFound { entity: String, field: String },
}

pub type Result<T> = std::result::Result<T, SemanticError>;
