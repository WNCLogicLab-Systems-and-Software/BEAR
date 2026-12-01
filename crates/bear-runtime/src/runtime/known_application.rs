use super::software_inventory::{SoftwareInventory, SoftwareSection, SoftwareToolId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownApplication {
    Steam,
}

impl KnownApplication {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Steam => "Steam",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationPresence {
    Available,
    NotDetected,
    Unknown,
}

impl ApplicationPresence {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::NotDetected => "not detected",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownApplicationStatus {
    pub application: KnownApplication,
    pub presence: ApplicationPresence,
    pub source: &'static str,
}

impl KnownApplicationStatus {
    pub fn render(&self) -> String {
        format!(
            "APPLICATION STATUS\nApplication: {}\nStatus: {}\nSource: BEAR software inventory",
            self.application.label(),
            self.presence.label()
        )
    }
}

pub fn resolve_known_application(name: &str) -> Option<KnownApplication> {
    match name.trim().to_ascii_lowercase().as_str() {
        "steam" => Some(KnownApplication::Steam),
        _ => None,
    }
}

pub fn known_application_status(
    inventory: &SoftwareInventory,
    application: KnownApplication,
) -> KnownApplicationStatus {
    let presence = match (&inventory.tools, application) {
        (SoftwareSection::Available { value }, KnownApplication::Steam) => value
            .iter()
            .find(|tool| tool.id == SoftwareToolId::Steam)
            .map(|tool| {
                if tool.available {
                    ApplicationPresence::Available
                } else {
                    ApplicationPresence::NotDetected
                }
            })
            .unwrap_or(ApplicationPresence::Unknown),
        (SoftwareSection::Unavailable { .. } | SoftwareSection::Failed { .. }, _) => {
            ApplicationPresence::Unknown
        }
    };

    KnownApplicationStatus {
        application,
        presence,
        source: "software_inventory",
    }
}
