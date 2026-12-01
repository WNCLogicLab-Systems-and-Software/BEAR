use std::fmt;

use crate::runtime::error::RuntimeError;
use crate::runtime::permission::Permission;

pub const MAX_PLAN_GOAL_CHARS: usize = 240;
pub const MAX_PLAN_ITEM_CHARS: usize = 320;
pub const MAX_PLAN_STEPS: usize = 16;
pub const MAX_PLAN_LIST_ITEMS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionLevel {
    Safe,
    Sensitive,
    Critical,
}

impl fmt::Display for PermissionLevel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Safe => write!(formatter, "SAFE"),
            Self::Sensitive => write!(formatter, "SENSITIVE"),
            Self::Critical => write!(formatter, "CRITICAL"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanStep {
    sequence: u32,
    description: String,
    capability: Option<String>,
    permission: PermissionLevel,
}

impl PlanStep {
    pub fn new(
        sequence: u32,
        description: impl AsRef<str>,
        capability: Option<&str>,
        permission: PermissionLevel,
    ) -> Result<Self, RuntimeError> {
        if sequence == 0 {
            return Err(RuntimeError::InvalidConfiguration(
                "plan step sequence must begin at one".to_string(),
            ));
        }

        let description = validate_plan_text(
            "plan step description",
            description.as_ref(),
            MAX_PLAN_ITEM_CHARS,
        )?;
        let capability = capability
            .map(|value| validate_plan_text("plan capability", value, MAX_PLAN_ITEM_CHARS))
            .transpose()?;

        Ok(Self {
            sequence,
            description,
            capability,
            permission,
        })
    }

    pub fn sequence(&self) -> u32 {
        self.sequence
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    pub fn capability(&self) -> Option<&str> {
        self.capability.as_deref()
    }

    pub fn permission(&self) -> PermissionLevel {
        self.permission
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanPermission {
    level: PermissionLevel,
    reason: String,
    permissions: Vec<Permission>,
}

impl PlanPermission {
    pub fn new(
        level: PermissionLevel,
        reason: impl AsRef<str>,
        permissions: Vec<Permission>,
    ) -> Result<Self, RuntimeError> {
        let reason = validate_plan_text(
            "plan permission reason",
            reason.as_ref(),
            MAX_PLAN_ITEM_CHARS,
        )?;
        if permissions.is_empty() {
            return Err(RuntimeError::InvalidConfiguration(
                "plan permission must name at least one permission".to_string(),
            ));
        }

        Ok(Self {
            level,
            reason,
            permissions,
        })
    }

    pub fn level(&self) -> PermissionLevel {
        self.level
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub fn permissions(&self) -> &[Permission] {
        &self.permissions
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanRisk {
    description: String,
    mitigation: String,
}

impl PlanRisk {
    pub fn new(
        description: impl AsRef<str>,
        mitigation: impl AsRef<str>,
    ) -> Result<Self, RuntimeError> {
        Ok(Self {
            description: validate_plan_text(
                "plan risk description",
                description.as_ref(),
                MAX_PLAN_ITEM_CHARS,
            )?,
            mitigation: validate_plan_text(
                "plan risk mitigation",
                mitigation.as_ref(),
                MAX_PLAN_ITEM_CHARS,
            )?,
        })
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    pub fn mitigation(&self) -> &str {
        &self.mitigation
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanCandidate {
    goal: String,
    steps: Vec<PlanStep>,
    permissions: Vec<PlanPermission>,
    risks: Vec<PlanRisk>,
    expected_results: Vec<String>,
    rollback_notes: Vec<String>,
}

impl PlanCandidate {
    pub fn new(
        goal: impl AsRef<str>,
        steps: Vec<PlanStep>,
        permissions: Vec<PlanPermission>,
        risks: Vec<PlanRisk>,
        expected_results: Vec<String>,
        rollback_notes: Vec<String>,
    ) -> Result<Self, RuntimeError> {
        let goal = validate_plan_text("plan goal", goal.as_ref(), MAX_PLAN_GOAL_CHARS)?;
        validate_steps(&steps)?;
        validate_count("plan permissions", permissions.len())?;
        validate_count("plan risks", risks.len())?;
        let expected_results = validate_list("expected result", expected_results)?;
        let rollback_notes = validate_list("rollback note", rollback_notes)?;

        Ok(Self {
            goal,
            steps,
            permissions,
            risks,
            expected_results,
            rollback_notes,
        })
    }

    pub fn minimal(goal: impl AsRef<str>, steps: Vec<PlanStep>) -> Result<Self, RuntimeError> {
        Self::new(goal, steps, Vec::new(), Vec::new(), Vec::new(), Vec::new())
    }

    pub fn goal(&self) -> &str {
        &self.goal
    }

    pub fn steps(&self) -> &[PlanStep] {
        &self.steps
    }

    pub fn permissions(&self) -> &[PlanPermission] {
        &self.permissions
    }

    pub fn risks(&self) -> &[PlanRisk] {
        &self.risks
    }

    pub fn expected_results(&self) -> &[String] {
        &self.expected_results
    }

    pub fn rollback_notes(&self) -> &[String] {
        &self.rollback_notes
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    id: String,
    candidate: PlanCandidate,
}

impl Plan {
    pub fn from_candidate(
        id: impl AsRef<str>,
        candidate: PlanCandidate,
    ) -> Result<Self, RuntimeError> {
        Ok(Self {
            id: validate_plan_text("plan identifier", id.as_ref(), MAX_PLAN_ITEM_CHARS)?,
            candidate,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn goal(&self) -> &str {
        self.candidate.goal()
    }

    pub fn steps(&self) -> &[PlanStep] {
        self.candidate.steps()
    }

    pub fn candidate(&self) -> &PlanCandidate {
        &self.candidate
    }

    pub fn is_executable(&self) -> bool {
        false
    }

    pub fn render(&self) -> String {
        let mut rendered = format!(
            "PLAN {}\nGoal: {}\nStatus: PROPOSED / NON-EXECUTABLE\n\nSteps:",
            self.id,
            self.goal()
        );

        for step in self.candidate.steps() {
            rendered.push_str(&format!(
                "\n{}. [{}] {}",
                step.sequence(),
                step.permission(),
                step.description()
            ));
            if let Some(capability) = step.capability() {
                rendered.push_str(&format!(" (capability: {capability})"));
            }
        }

        rendered.push_str("\n\nPermissions:");
        if self.candidate.permissions().is_empty() {
            rendered.push_str("\n- None");
        } else {
            for permission in self.candidate.permissions() {
                let mut names = permission
                    .permissions()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>();
                names.sort();
                rendered.push_str(&format!(
                    "\n- [{}] {}: {}",
                    permission.level(),
                    names.join(", "),
                    permission.reason()
                ));
            }
        }

        rendered.push_str("\n\nRisks:");
        if self.candidate.risks().is_empty() {
            rendered.push_str("\n- None");
        } else {
            for risk in self.candidate.risks() {
                rendered.push_str(&format!(
                    "\n- {} — {}",
                    risk.description(),
                    risk.mitigation()
                ));
            }
        }

        render_string_list(
            &mut rendered,
            "Expected results",
            self.candidate.expected_results(),
        );
        render_string_list(
            &mut rendered,
            "Rollback notes",
            self.candidate.rollback_notes(),
        );
        rendered
    }
}

pub fn validate_plan_text(
    label: &str,
    value: &str,
    max_chars: usize,
) -> Result<String, RuntimeError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(RuntimeError::InvalidConfiguration(format!(
            "{label} cannot be blank"
        )));
    }
    if trimmed
        .chars()
        .any(|character| character == '\r' || character == '\n' || character.is_control())
    {
        return Err(RuntimeError::InvalidConfiguration(format!(
            "{label} must be a single line without control characters"
        )));
    }
    if trimmed.chars().count() > max_chars {
        return Err(RuntimeError::InvalidConfiguration(format!(
            "{label} cannot exceed {max_chars} characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_steps(steps: &[PlanStep]) -> Result<(), RuntimeError> {
    if steps.is_empty() || steps.len() > MAX_PLAN_STEPS {
        return Err(RuntimeError::InvalidConfiguration(format!(
            "a plan requires one to {MAX_PLAN_STEPS} steps"
        )));
    }

    for (index, step) in steps.iter().enumerate() {
        let expected = (index + 1) as u32;
        if step.sequence() != expected {
            return Err(RuntimeError::InvalidConfiguration(format!(
                "plan steps must be sequential and begin at one; expected {expected}, got {}",
                step.sequence()
            )));
        }
    }
    Ok(())
}

fn validate_count(label: &str, count: usize) -> Result<(), RuntimeError> {
    if count > MAX_PLAN_LIST_ITEMS {
        return Err(RuntimeError::InvalidConfiguration(format!(
            "{label} cannot contain more than {MAX_PLAN_LIST_ITEMS} items"
        )));
    }
    Ok(())
}

fn validate_list(label: &str, items: Vec<String>) -> Result<Vec<String>, RuntimeError> {
    validate_count(label, items.len())?;
    items
        .into_iter()
        .map(|item| validate_plan_text(label, &item, MAX_PLAN_ITEM_CHARS))
        .collect()
}

fn render_string_list(rendered: &mut String, heading: &str, items: &[String]) {
    rendered.push_str(&format!("\n\n{heading}:"));
    if items.is_empty() {
        rendered.push_str("\n- None");
    } else {
        for item in items {
            rendered.push_str("\n- ");
            rendered.push_str(item);
        }
    }
}
