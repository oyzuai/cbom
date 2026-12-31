//! Validate data against only the bundled CycloneDX JSON schemas.
use crate::{compare, rules::Unique, Budget};
use jsonschema::{
    error::{TypeKind, ValidationErrorKind},
    PatternOptions,
};
use serde_json::{json, Value};
use std::{path::Path, sync::LazyLock};

const WORK: usize = 64 << 20;
const MAX_ERRORS: usize = 100;
const LIMIT: &str = "validation work limit exceeded";

pub fn check(path: &Path) -> Value {
    match compare::read_bytes(path).and_then(|bytes| parse(&bytes)) {
        Ok(answer) => answer,
        Err(message) => json!({"valid":false,"errors":[{"path":"/","message":message}]}),
    }
}

/// Validate an in-memory document under the same limits as a regular file.
pub fn parse(bytes: &[u8]) -> Result<Value, String> {
    let Unique(document) = compare::parse_json(bytes)?;
    let budget = Budget::of(WORK);
    charge(&document, &budget, 1)?;
    let version = document["specVersion"].as_str().unwrap_or_default();
    type Schema = LazyLock<Result<jsonschema::Validator, &'static str>>;
    static V16: Schema =
        LazyLock::new(|| build(include_str!("../tests/schemas/bom-1.6.schema.json")));
    static V17: Schema =
        LazyLock::new(|| build(include_str!("../tests/schemas/bom-1.7.schema.json")));
    let schema = match version {
        "1.6" => &V16,
        "1.7" => &V17,
        _ => {
            return Ok(
                json!({"valid":false,"errors":[{"path":"/specVersion","message":"expected CycloneDX version 1.6 or 1.7"}]}),
            )
        }
    };
    let validator = schema.as_ref().map_err(|e| e.to_string())?;
    let mut errors = Vec::new();
    for error in validator.iter_errors(&document) {
        if errors.len() == MAX_ERRORS {
            errors.push(json!({"path":"/","message":"validation error limit reached"}));
            break;
        }
        let pointer = error.instance_path().as_str();
        let path = if pointer.is_empty() { "/" } else { pointer };
        // Error Display can include whole values, including credentials.
        let message = match error.kind() {
            ValidationErrorKind::Required { property } => {
                format!("missing required field {property}")
            }
            ValidationErrorKind::AdditionalProperties { .. } => {
                "contains unexpected properties".to_owned()
            }
            ValidationErrorKind::Type {
                kind: TypeKind::Single(kind),
            } => format!("expected JSON type {kind}"),
            ValidationErrorKind::Type {
                kind: TypeKind::Multiple(kinds),
            } => format!(
                "expected one of these JSON types: {}",
                kinds
                    .iter()
                    .map(|k| k.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            ValidationErrorKind::Minimum { limit } => format!("must be at least {limit}"),
            ValidationErrorKind::Maximum { limit } => format!("must be at most {limit}"),
            ValidationErrorKind::Pattern { .. } => {
                "text does not match the required pattern".to_owned()
            }
            ValidationErrorKind::Format { format } => format!("expected {format} format"),
            ValidationErrorKind::UniqueItems => "array contains duplicate items".to_owned(),
            ValidationErrorKind::Enum { .. } => {
                "value is not one of the allowed choices".to_owned()
            }
            kind => format!(
                "does not meet the schema requirement for {}",
                kind.keyword()
            ),
        };
        errors.push(json!({"path":path,"message":message}));
    }
    Ok(json!({"valid":errors.is_empty(),"specVersion":version,"errors":errors}))
}

// Bound recursive schema work before asking the engine to construct any errors.
fn charge(value: &Value, budget: &Budget, depth: usize) -> Result<(), &'static str> {
    if depth > 32 {
        return Err("validation depth limit exceeded");
    }
    budget.spend(256 * depth).ok_or(LIMIT)?;
    match value {
        Value::String(s) => budget.spend(s.len() * depth).ok_or(LIMIT)?,
        Value::Object(fields) => {
            for (name, child) in fields {
                if name.len() > 128 {
                    return Err("validation field name limit exceeded");
                }
                charge(child, budget, depth + 1)?;
            }
        }
        Value::Array(items) => {
            for child in items {
                charge(child, budget, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn build(schema: &str) -> Result<jsonschema::Validator, &'static str> {
    let parse = |schema: &str| {
        serde_json::from_str::<Value>(schema).map_err(|_| "cannot read bundled schema")
    };
    let mut registry = jsonschema::Registry::new();
    for (name, source) in [
        ("spdx", include_str!("../tests/schemas/spdx.schema.json")),
        (
            "jsf-0.82",
            include_str!("../tests/schemas/jsf-0.82.schema.json"),
        ),
        (
            "cryptography-defs",
            include_str!("../tests/schemas/cryptography-defs.schema.json"),
        ),
    ] {
        registry = registry
            .add(
                format!("http://cyclonedx.org/schema/{name}.schema.json"),
                parse(source)?,
            )
            .map_err(|_| "cannot register bundled schema")?;
    }
    let registry = registry
        .prepare()
        .map_err(|_| "cannot prepare bundled schemas")?;
    jsonschema::options()
        .with_registry(&registry)
        .with_pattern_options(PatternOptions::regex())
        .build(&parse(schema)?)
        .map_err(|_| "cannot compile bundled schema")
}
