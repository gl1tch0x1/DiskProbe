pub mod filesystem;
pub mod windows_registry;

use crate::model::{AllocationEstimate, CrossCheck, FilesystemTimes, TimelineSection};
use chrono::{DateTime, Utc};

pub fn build(
    fs: Option<FilesystemTimes>,
    host_first_install: Option<DateTime<Utc>>,
    host_last_connected: Option<DateTime<Utc>>,
    farm_assembly_date: Option<String>,
) -> TimelineSection {
    let mut cross = Vec::new();
    if let Some(ref f) = fs {
        if let Some(t) = f.mkfs_time_utc {
            cross.push(CrossCheck {
                source: format!("{}:mkfs_time", f.fstype),
                value: t.to_rfc3339(),
                role: "allocation_lower_bound".into(),
            });
        }
    }
    if let Some(t) = host_first_install {
        cross.push(CrossCheck {
            source: "windows_usbstor_0065".into(),
            value: t.to_rfc3339(),
            role: "host_first_seen".into(),
        });
    }
    if let Some(ref a) = farm_assembly_date {
        cross.push(CrossCheck {
            source: "farm_assembly_date".into(),
            value: a.clone(),
            role: "manufacture_lower_bound".into(),
        });
    }

    let estimate = fs
        .as_ref()
        .and_then(|f| f.mkfs_time_utc)
        .map(|t| AllocationEstimate {
            estimated_utc: t,
            source: "filesystem_mkfs_time".into(),
            confidence: 0.78,
            cross_checks: cross.clone(),
        });

    TimelineSection {
        allocation_time_estimate: estimate,
        filesystem: fs,
        host_first_install,
        host_last_connected,
        farm_assembly_date,
    }
}
