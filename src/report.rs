use crate::error::Result;
use crate::model::Report;

pub fn to_json_pretty(report: &Report) -> Result<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

pub fn to_json_compact(report: &Report) -> Result<String> {
    Ok(serde_json::to_string(report)?)
}
