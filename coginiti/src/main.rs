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

//! `ossie-coginiti`: converts between Coginiti `.smdl` layers and Ossie
//! documents. `import` reads a layer and writes an Ossie document; `export`
//! reads an Ossie document and writes `.smdl` files. Findings and the
//! summary go to stderr; a failed conversion exits with code 2.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ossie_coginiti::metadata::ossie::export::export;
use ossie_coginiti::metadata::ossie::import::{import, ImportOptions};
use ossie_coginiti::metadata::ossie::{Diagnostic, Severity};
use ossie_coginiti::metadata::MetadataProvider;

#[derive(Parser)]
#[command(name = "ossie-coginiti", version, about = "Coginiti .smdl <-> Ossie converter")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Coginiti layer (a folder of .smdl files, or one file) -> Ossie document (.yaml/.json)
    Import {
        /// Folder of .smdl files (searched recursively) or a single .smdl file
        #[arg(short, long)]
        input: PathBuf,
        /// Ossie document to write; a .json extension writes JSON, anything else YAML
        #[arg(short, long)]
        output: PathBuf,
        /// Model name in the document (default: the input folder or file name)
        #[arg(long)]
        name: Option<String>,
        /// Platform the layer's expressions are written for, e.g. snowflake
        #[arg(long, default_value = "")]
        platform: String,
    },
    /// Ossie document (.yaml/.json) -> Coginiti .smdl files
    Export {
        /// Ossie document to read
        #[arg(short, long)]
        input: PathBuf,
        /// Folder to write the .smdl files to; created when missing
        #[arg(short, long)]
        output: PathBuf,
        /// Target platform; selects the preferred expression dialect
        #[arg(long, default_value = "")]
        platform: String,
        /// Database of the target connection; checked against the datasets' sources
        #[arg(long)]
        database: Option<String>,
    },
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Import {
            input,
            output,
            name,
            platform,
        } => smdl_to_ossie(&input, &output, name, &platform),
        Command::Export {
            input,
            output,
            platform,
            database,
        } => ossie_to_smdl(&input, &output, platform, database),
    };
    match result {
        Ok(summary) => {
            eprintln!("{summary}");
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("error: {reason}");
            ExitCode::from(2)
        }
    }
}

fn smdl_to_ossie(input: &Path, output: &Path, name: Option<String>, platform: &str) -> Result<String, String> {
    let files = read_layer(input)?;
    if files.is_empty() {
        return Err(format!("{}: no .smdl files found", input.display()));
    }
    let mut metadata =
        MetadataProvider::layer_files_metadata(&files, platform).map_err(|e| format!("{}: {e}", input.display()))?;
    metadata.catalog_name = name.unwrap_or_else(|| layer_name(input));
    metadata.platform = platform.to_string();

    let success = export(&metadata).map_err(|failure| {
        print_diagnostics(&failure.diagnostics);
        match failure.failing_asset {
            Some(asset) => format!("{asset}: {}", failure.failure_reason),
            None => failure.failure_reason,
        }
    })?;
    print_diagnostics(&success.diagnostics);

    let document = if is_json(output) {
        let value: serde_json::Value =
            serde_yaml_bw::from_str(&success.yaml).map_err(|e| format!("cannot convert the document to JSON: {e}"))?;
        serde_json::to_string_pretty(&value).map_err(|e| e.to_string())? + "\n"
    } else {
        success.yaml
    };
    std::fs::write(output, document).map_err(|e| format!("{}: {e}", output.display()))?;
    let counts = success.counts;
    Ok(format!(
        "Wrote {} dataset(s), {} metric(s), {} relationship(s) to {}.",
        counts.dataset_count,
        counts.metric_count,
        counts.relationship_count,
        output.display()
    ))
}

fn ossie_to_smdl(input: &Path, output: &Path, platform: String, database: Option<String>) -> Result<String, String> {
    let document = std::fs::read(input).map_err(|e| format!("{}: {e}", input.display()))?;
    let options = ImportOptions {
        database,
        platform,
        existing_files: Vec::new(),
    };
    let success = import(&document, &options).map_err(|failure| {
        print_diagnostics(&failure.diagnostics);
        match failure.failing_dataset {
            Some(dataset) => format!("{}: dataset '{dataset}': {}", input.display(), failure.failure_reason),
            None => format!("{}: {}", input.display(), failure.failure_reason),
        }
    })?;
    print_diagnostics(&success.diagnostics);

    for file in &success.files {
        let path = output.join(&file.relative_path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        std::fs::write(&path, &file.content).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(format!(
        "Wrote {} .smdl file(s) with {} entity(ies) to {}.",
        success.files.len(),
        success.counts.entity_count,
        output.display()
    ))
}

/// The `.smdl` files of a layer as (relative path, content), sorted by path.
fn read_layer(input: &Path) -> Result<Vec<(String, String)>, String> {
    let mut paths = Vec::new();
    if input.is_dir() {
        collect_smdl(input, &mut paths)?;
    } else {
        paths.push(input.to_path_buf());
    }
    paths.sort();
    let root = if input.is_dir() {
        input
    } else {
        input.parent().unwrap_or(Path::new(""))
    };
    paths
        .into_iter()
        .map(|path| {
            let content = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            Ok((relative, content))
        })
        .collect()
}

fn collect_smdl(dir: &Path, paths: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        if path.is_dir() {
            collect_smdl(&path, paths)?;
        } else if path.extension().is_some_and(|ext| ext == "smdl") {
            paths.push(path);
        }
    }
    Ok(())
}

fn layer_name(input: &Path) -> String {
    let path = if input.is_dir() {
        input.canonicalize().unwrap_or_else(|_| input.to_path_buf())
    } else {
        input.with_extension("")
    };
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "coginiti_semantic_model".to_string())
}

fn is_json(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
}

fn print_diagnostics(diagnostics: &[Diagnostic]) {
    for diagnostic in diagnostics {
        let severity = match diagnostic.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
        };
        let scope: Vec<&str> = [&diagnostic.dataset, &diagnostic.item]
            .into_iter()
            .filter_map(|part| part.as_deref())
            .collect();
        if scope.is_empty() {
            eprintln!("{severity} [{}]: {}", diagnostic.code, diagnostic.message);
        } else {
            eprintln!(
                "{severity} [{}] {}: {}",
                diagnostic.code,
                scope.join("."),
                diagnostic.message
            );
        }
    }
}
