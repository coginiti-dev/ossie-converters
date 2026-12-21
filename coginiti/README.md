<!--
  Licensed to the Apache Software Foundation (ASF) under one
  or more contributor license agreements.  See the NOTICE file
  distributed with this work for additional information
  regarding copyright ownership.  The ASF licenses this file
  to you under the Apache License, Version 2.0 (the
  "License"); you may not use this file except in compliance
  with the License.  You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing,
  software distributed under the License is distributed on an
  "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
  KIND, either express or implied.  See the License for the
  specific language governing permissions and limitations
  under the License.
-->

# apache-ossie-coginiti

Bidirectional converter between **Coginiti semantic models** (`.smdl` files)
and **Ossie** ([Apache Ossie](https://ossie.apache.org/)) documents.

This package is licensed under **Apache-2.0**. It is the Coginiti converter
in the Ossie converter ecosystem, written in Rust. The conversion code is the
one the Coginiti product uses, cut down to the converter, its SMDL model,
parser and layer loader, and the parser side of each platform's SQL dialect.
The `.smdl` layers under `tests/metadata/` are test layers of the Coginiti
semantic layer.

`vendor_name` for this converter's extension: `COGINITI`.

## Requirements

- Rust: `rust-toolchain.toml` pins the toolchain, and `rustup` installs it on
  the first `cargo` run.
- The `ossie` git submodule: the build embeds its JSON Schema, and the tests
  read its examples. `git submodule update --init`.

## Build and test

```bash
cd coginiti
cargo test --locked
cargo build --release --locked   # target/release/ossie-coginiti
cargo deny check                 # licenses and advisories, see deny.toml
```

## Usage

The verbs follow this repository's convention: `import` reads the vendor
format and writes Ossie, `export` reads Ossie and writes the vendor format.
Findings and the summary go to stderr. A failed conversion exits with code 2.

```bash
# Coginiti layer (a folder of .smdl files, or one file) -> Ossie document
ossie-coginiti import -i path/to/layer -o model.yaml [--name NAME] [--platform PLATFORM]

# Ossie document -> .smdl files, one per dataset
ossie-coginiti export -i model.yaml -o path/to/layer [--platform PLATFORM] [--database DB]
```

- `--name`: the model name in the document. The default is the input folder
  or file name.
- `--platform`: the Coginiti platform the expressions are written for:
  `snowflake`, `bigquery`, `databricks`, `postgres`, `redshift`,
  `yellowbrick`, `ms sql`, `oracle`, `db2 warehouse`, `netezza`, `teradata`
  or `datafusion`. It selects the SQL parser dialect and the dialect token
  (`SNOWFLAKE`, `BIGQUERY`, `DATABRICKS`, `POSTGRES`, `REDSHIFT`,
  `YELLOWBRICK`, `MSSQL`, `ORACLE`, `DB2`, `NETEZZA`, `TERADATA`): `import`
  writes each expression under that token and under `ANSI_SQL` in
  `nonportable_dialects`, plus the `sql` key when the expression is portable
  OSSIE_SQL_2026; `export` reads the token's entry, then `ANSI_SQL`, then
  `sql`. Entries in any other dialect are ignored. It also selects how a
  domain template writes a text value.
- `--database`: the database of the target connection. A dataset whose
  3-part `source` names another database fails the conversion. Without it,
  the check only warns (`database_unverified`).
- An output name ending in `.json` writes JSON; anything else writes YAML.

Every Ossie input is validated against `ossie/core-spec/ossie-schema.json`
of the pinned `ossie` submodule before conversion, and every Ossie output is
validated before it is written. The converter reads and writes Ossie
`0.3.0.dev0`; a test fails when the submodule pin moves to another version.
Documents of other versions, including Ossie 0.1.1, are rejected.

## Mapping

| Ossie | Coginiti `.smdl` |
|---|---|
| document (one model) | one layer: a folder of `.smdl` files, one entity per file |
| `datasets[]` | `entity` blocks; `source` becomes `schema_name` + `table_name`, or `query`. A structured source `{kind: table, identifier: [...]}` gives the same parts, each kept whole; `import` writes it when the dotted string would read back as another schema or table, such as for a name with `.` or a space |
| `datasets[].fields[]` | `dimension` blocks; `datatype` selects the dimension `type`. A column that a measure, key or relationship names but no dimension declares becomes a hidden field |
| `datasets[].metrics[]` (dataset-scoped) | `measure` blocks on that entity; `import` writes a plain measure over its own entity here |
| `metrics[]` (model-scoped) | `measure` blocks on the entity the aggregate reads; a ratio of aggregates becomes hidden leaf measures plus a derived measure. `import` writes derived and cross-entity measures here |
| `relationships[]` | `relationship` blocks; `from_columns`/`to_columns` become the join `expr`, `from`/`to` and the cardinality its `type` |
| `expression.sql` and `expression.nonportable_dialects[]` | one expression, chosen by `--platform` |
| `nonportable_extensions[]` with `vendor_name: COGINITI` | the `.smdl` properties Ossie has no slot for |

### The COGINITI extension

`nonportable_extensions[].data` holds a JSON object. Version 1 has these keys:

| Key | On | Meaning |
|---|---|---|
| `v` | every payload | payload version, always `1` |
| `hidden` | field, metric | the `.smdl` `hidden` flag |
| `label` | dataset, metric, relationship | the `.smdl` label |
| `filter`, `measure_expr` | metric | a filtered measure: the metric carries the CASE-folded aggregate, these keep the original filter and expression |
| `derived_expr`, `entity` | metric | a derived measure's formula over other measures, and the entity that owns the measure |
| `cumulative` | metric | a cumulative measure's base measure, `window` or `grain_to_date`, and time dimension; the metric carries the window over the base aggregate |
| `non_additive` | metric | a non-additive measure's `non_additive` block; the metric carries the plain aggregate |
| `join_type`, `join_expr` | relationship | the original cardinality and join condition when Ossie's column arrays carry only part of it |
| `csl` | dataset | a source defined by a Coginiti CSL block: `{package, block}` |
| `field_expr` | field | the authored dimension expression when it names other dimensions; the field itself reads source columns |
| `original_name` | metric, relationship | the name before the exporter renamed it on a collision |
| `access_policy` | model | the layer's connection parameters, domain templates, tenancy and domains, as authored `.smdl` blocks with the file each came from |

A consumer that ignores the extension still gets correct numbers: filters are
folded into the metric SQL and derived measures are expanded.

## Known limitations

- **Other vendors' `nonportable_extensions` are dropped.** `.smdl` has no
  place to store them. Each drop is reported as a `foreign_extension_dropped` warning
  that names the vendors; nothing is dropped silently. An Ossie → `.smdl` →
  Ossie round trip therefore loses them.
- **No `unique_keys`, `is_time`, model-level `description`/`ai_context`, or
  `ai_context` instructions in `.smdl`.** They are dropped with a warning on
  `export` and are never written on `import`.
- **Metrics must be aggregates the converter knows.** A metric with a window
  (`OVER`), a nested aggregate, or a column outside every aggregate is
  skipped with `metric_not_importable`. A metric over several datasets needs
  a relationship path between them.
- **Joins must have an equality core.** A relationship whose condition has no
  `from.x = to.y` equality cannot be written as Ossie column arrays and is
  left out on `import`.
- **Data types:** `Time` becomes `text` and `DateTimeTz` becomes `datetime`.
- **Databases:** `.smdl` has no database attribute. The database part of a
  3-part `source` is checked against `--database` and then dropped. A
  structured source of 4 or more parts is refused (`source_not_importable`).
- **Expressions keep one dialect.** `.smdl` stores one expression per
  dimension or measure, so the other entries are dropped on `export`.
- **Access policies are not portable.** Ossie has no domains and no row
  isolation, so a consumer of the document reads the ungoverned model.
  `import` warns (`access_policy_not_portable`) and stashes the blocks in the
  COGINITI extension; `export` writes them back and reports each block it
  restores or leaves out.
- **Cumulative and non-additive measures are approximated.** The window and
  the plain aggregate are right only when the consumer groups by the time
  dimension alone; `import` warns `measure_approximated`, and `export` restores
  the measure from the COGINITI extension.
- **`display_name` and `extended_metadata`** are not read and not written.

## Layout

| Path | Contents |
|---|---|
| `src/main.rs` | the `ossie-coginiti` CLI |
| `src/metadata/ossie/` | the converter: `import.rs` (Ossie → `.smdl`), `export.rs` (`.smdl` → Ossie), the Ossie model, schema validation and the COGINITI extension |
| `src/metadata/` | the `.smdl` model, parser and layer loader |
| `src/sql/platform/` | the parser dialect and string literal syntax of each Coginiti platform |
| `src/metadata/ossie/interop_tests.rs` | imports the examples of the `ossie` submodule, read in place |
| `tests/metadata/` | the retail and tenancy test layers the export tests convert |
| `tests/tpcds_baseline.rs` | the TPC-DS baseline against the `ossie` submodule |
