use crate::runtime::operation_registry::OperationId;
use crate::runtime::permission::PermissionSet;
use crate::runtime::resource_request::ResourceAllocation;

/// Capability primitive representing a system ability exposed by an OS service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    id: String,
    name: String,
    description: String,
    owner_service: String,
    permissions: PermissionSet,
    resource_requirements: Vec<ResourceAllocation>,
    enabled: bool,
    allowed_operations: Vec<OperationId>,
}

impl Capability {
    /// Construct a new Capability.
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        description: impl Into<String>,
        owner_service: impl Into<String>,
        permissions: PermissionSet,
        resource_requirements: Vec<ResourceAllocation>,
    ) -> Self {
        let id = id.into();
        let allowed_operations = default_allowed_operations(&id);
        Self {
            id,
            name: name.into(),
            description: description.into(),
            owner_service: owner_service.into(),
            permissions,
            resource_requirements,
            enabled: true,
            allowed_operations,
        }
    }

    /// Declare the exact registered operations this capability may authorize.
    /// Capabilities without a declared or built-in allowlist fail closed for
    /// typed authority requests.
    pub fn with_allowed_operations(mut self, operations: &[OperationId]) -> Self {
        self.allowed_operations = operations.to_vec();
        self
    }

    pub fn supports_operation(&self, operation_id: OperationId) -> bool {
        self.allowed_operations.contains(&operation_id)
    }

    /// Unique capability identifier (e.g., "filesystem.read").
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Display name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Description of the capability function.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// Service that owns and provides the capability.
    pub fn owner_service(&self) -> &str {
        &self.owner_service
    }

    /// Permissions required to exercise this capability.
    pub fn permissions(&self) -> &PermissionSet {
        &self.permissions
    }

    /// Hardware resource requirements needed to execute.
    pub fn resource_requirements(&self) -> &[ResourceAllocation] {
        &self.resource_requirements
    }

    /// Is capability enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Enable capability.
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable capability.
    pub fn disable(&mut self) {
        self.enabled = false;
    }
}

fn default_allowed_operations(capability_id: &str) -> Vec<OperationId> {
    match capability_id {
        "workspace.read" | "filesystem.read" | "fs.read" | "research.search" => {
            vec![OperationId::CapabilityShow]
        }
        "workspace.write" | "filesystem.write" | "fs.write" => {
            vec![OperationId::ProjectSet]
        }
        "terminal.execute" => vec![OperationId::CapabilityShow],
        _ => Vec::new(),
    }
}

impl std::fmt::Display for Capability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Capability[{}]: '{}' (Owner: {}, Permissions: {}, Enabled: {})",
            self.id, self.name, self.owner_service, self.permissions, self.enabled
        )
    }
}
