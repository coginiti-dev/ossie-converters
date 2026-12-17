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

//! Serde model of an Apache Ossie semantic model document.
//!
//! Mirrors the vendored 0.3.0.dev0 core schema. A 0.1.1 document
//! deserializes into the same model once its keys are renamed: it simply
//! leaves the later additions (`datatype`, `cardinality`, `sql`,
//! dataset-scoped metrics) unset. Serialization support exists for the
//! export direction.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A 0.3.0.dev0 document: `version` plus exactly one semantic model whose
/// properties sit at the root.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OssieDocument {
    pub version: String,
    #[serde(flatten)]
    pub model: SemanticModel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SemanticModel {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ai_context: Option<AiContext>,
    pub datasets: Vec<Dataset>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relationships: Vec<Relationship>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metrics: Vec<Metric>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nonportable_extensions: Vec<NonportableExtension>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Dataset {
    pub name: String,
    pub source: Source,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub primary_key: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unique_keys: Vec<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ai_context: Option<AiContext>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<Field>,
    /// Dataset-scoped metrics (0.3.0): unqualified field names, plus
    /// `source.column` for a column of the dataset's source.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metrics: Vec<Metric>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nonportable_extensions: Vec<NonportableExtension>,
}

/// A dataset's `source`: a string, or an object identified by `kind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Source {
    /// A physical reference (`database.schema.table`, fewer parts allowed)
    /// or a SQL query.
    Text(String),
    Structured(StructuredSource),
}

/// The object form of a `source`. The schema accepts only the kinds named
/// here, so a document with another kind fails validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StructuredSource {
    /// A table or view: name parts, outermost first, each one name as
    /// stored, so a part may contain `.` and needs no quoting.
    Table { identifier: Vec<String> },
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Source::Text(text) => f.write_str(text),
            Source::Structured(StructuredSource::Table { identifier }) => {
                write!(f, "table [{}]", identifier.join(", "))
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    pub expression: Expression,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dimension: Option<DimensionMeta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub datatype: Option<OssieDataType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ai_context: Option<AiContext>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nonportable_extensions: Vec<NonportableExtension>,
}

/// Dimension metadata: currently only the temporal-role marker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DimensionMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_time: Option<bool>,
}

/// At least one of `sql` and `nonportable_dialects` is present (0.3.0;
/// older documents carry only the dialect list).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Expression {
    /// The portable expression, in `OSSIE_SQL_2026`: the only place the
    /// language applies, so an `OSSIE_SQL_2026` entry of
    /// `nonportable_dialects` is opaque (apache/ossie#868).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sql: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nonportable_dialects: Vec<DialectExpression>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DialectExpression {
    pub dialect: OssieDialect,
    pub expression: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Relationship {
    pub name: String,
    /// Dataset holding `from_columns`; the many side unless `cardinality`
    /// says otherwise.
    pub from: String,
    /// Dataset holding `to_columns`.
    pub to: String,
    pub from_columns: Vec<String>,
    pub to_columns: Vec<String>,
    /// Absent means `ManyToOne`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cardinality: Option<Cardinality>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ai_context: Option<AiContext>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nonportable_extensions: Vec<NonportableExtension>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Metric {
    pub name: String,
    pub expression: Expression,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub datatype: Option<OssieDataType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ai_context: Option<AiContext>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nonportable_extensions: Vec<NonportableExtension>,
}

/// Vendor-specific state Ossie carries without interpreting it. `data` is
/// an object in 0.3.0 and a JSON-encoded string in older documents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NonportableExtension {
    pub vendor_name: String,
    #[serde(serialize_with = "serialize_plain")]
    pub data: Value,
}

/// Serialize a JSON value with plain numbers. With serde_json's
/// `arbitrary_precision` feature a [`Value`] number serializes as a private
/// one-key map, which any serializer but serde_json's own (YAML here) writes
/// out verbatim.
fn serialize_plain<S: serde::Serializer>(value: &Value, serializer: S) -> Result<S::Ok, S::Error> {
    struct Plain<'v>(&'v Value);
    impl Serialize for Plain<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            use serde::ser::{SerializeMap, SerializeSeq};
            match self.0 {
                Value::Number(number) => match (number.as_u64(), number.as_i64(), number.as_f64()) {
                    (Some(unsigned), _, _) => serializer.serialize_u64(unsigned),
                    (None, Some(signed), _) => serializer.serialize_i64(signed),
                    (None, None, Some(float)) => serializer.serialize_f64(float),
                    (None, None, None) => serializer.serialize_str(&number.to_string()),
                },
                Value::Array(items) => {
                    let mut seq = serializer.serialize_seq(Some(items.len()))?;
                    for item in items {
                        seq.serialize_element(&Plain(item))?;
                    }
                    seq.end()
                }
                Value::Object(entries) => {
                    let mut map = serializer.serialize_map(Some(entries.len()))?;
                    for (key, item) in entries {
                        map.serialize_entry(key, &Plain(item))?;
                    }
                    map.end()
                }
                scalar => scalar.serialize(serializer),
            }
        }
    }
    Plain(value).serialize(serializer)
}

/// Relationship cardinality, from `from` to `to` (0.3.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Cardinality {
    /// Each `from` row matches at most one `to` row.
    ManyToOne,
    /// Each `to` row matches at most one `from` row.
    OneToMany,
    /// Both.
    OneToOne,
}

/// `ai_context` is either a plain string or a structured object.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AiContext {
    Text(String),
    Structured(StructuredAiContext),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuredAiContext {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub synonyms: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<String>,
}

/// Logical data type of a field or metric (absent in 0.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OssieDataType {
    String,
    Integer,
    Decimal,
    Float,
    Boolean,
    Date,
    Time,
    DateTime,
    DateTimeTz,
    Opaque,
}

/// Expression dialects. 0.3.0 accepts any non-empty string; the names the
/// converter does not know read as [`OssieDialect::Other`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OssieDialect {
    #[serde(rename = "ANSI_SQL")]
    AnsiSql,
    #[serde(rename = "SNOWFLAKE")]
    Snowflake,
    #[serde(rename = "MDX")]
    Mdx,
    #[serde(rename = "TABLEAU")]
    Tableau,
    #[serde(rename = "DATABRICKS")]
    Databricks,
    #[serde(rename = "MAQL")]
    Maql,
    #[serde(rename = "BIGQUERY")]
    BigQuery,
    #[serde(rename = "SIGMA")]
    Sigma,
    #[serde(rename = "THOUGHTSPOT")]
    ThoughtSpot,
    #[serde(rename = "DAX")]
    Dax,
    #[serde(rename = "HOLISTICS_AQL")]
    HolisticsAql,
    #[serde(rename = "POSTGRES")]
    Postgres,
    #[serde(rename = "REDSHIFT")]
    Redshift,
    // Not in the upstream registry (`extensions/dialects.md`), which accepts
    // any token: the name of the Coginiti platform, so the label is true.
    #[serde(rename = "YELLOWBRICK")]
    Yellowbrick,
    #[serde(rename = "MSSQL")]
    MsSql,
    #[serde(rename = "ORACLE")]
    Oracle,
    #[serde(rename = "DB2")]
    Db2,
    #[serde(rename = "NETEZZA")]
    Netezza,
    #[serde(rename = "TERADATA")]
    Teradata,
    /// Ossie's portable SQL expression language (`expression_language.md`),
    /// ANSI-SQL-compatible.
    #[serde(rename = "OSSIE_SQL_2026")]
    OssieSql2026,
    /// A dialect outside this list. Import never selects it; export never
    /// writes it.
    #[serde(other)]
    Other,
}

impl AiContext {
    /// The synonyms carried by this context, when structured.
    pub fn synonyms(&self) -> &[String] {
        match self {
            AiContext::Text(_) => &[],
            AiContext::Structured(s) => &s.synonyms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extension_data_writes_plain_numbers_to_yaml() {
        let extension = NonportableExtension {
            vendor_name: "COGINITI".into(),
            data: json!({"v": 1, "negative": -2, "ratio": 0.5, "nested": [{"n": 3}]}),
        };

        let yaml = serde_yaml_bw::to_string(&extension).unwrap();

        assert!(!yaml.contains("serde_json"), "{yaml}");
        let back: Value = serde_yaml_bw::from_str(&yaml).unwrap();
        assert_eq!(back["data"], extension.data);
    }
}
