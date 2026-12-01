use std::collections::HashSet;

/// Authorization permissions recognized by WorkbenchOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Permission {
    Read,
    Write,
    Execute,
    Network,
    Hardware,
    ModelAccess,
    Research,
    Administrative,
}

impl std::fmt::Display for Permission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Permission::Read => write!(f, "READ"),
            Permission::Write => write!(f, "WRITE"),
            Permission::Execute => write!(f, "EXECUTE"),
            Permission::Network => write!(f, "NETWORK"),
            Permission::Hardware => write!(f, "HARDWARE"),
            Permission::ModelAccess => write!(f, "MODEL_ACCESS"),
            Permission::Research => write!(f, "RESEARCH"),
            Permission::Administrative => write!(f, "ADMINISTRATIVE"),
        }
    }
}

impl std::str::FromStr for Permission {
    type Err = crate::runtime::error::RuntimeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "READ" => Ok(Permission::Read),
            "WRITE" => Ok(Permission::Write),
            "EXECUTE" => Ok(Permission::Execute),
            "NETWORK" => Ok(Permission::Network),
            "HARDWARE" => Ok(Permission::Hardware),
            "MODEL_ACCESS" => Ok(Permission::ModelAccess),
            "RESEARCH" => Ok(Permission::Research),
            "ADMINISTRATIVE" => Ok(Permission::Administrative),
            _ => Err(crate::runtime::error::RuntimeError::InvalidConfiguration(
                format!("unrecognized permission: {s}"),
            )),
        }
    }
}

/// Set of permissions attached to a capability or request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PermissionSet {
    permissions: HashSet<Permission>,
}

impl PermissionSet {
    /// Create an empty PermissionSet.
    pub fn new() -> Self {
        Self {
            permissions: HashSet::new(),
        }
    }

    /// Create a PermissionSet from a slice of permissions.
    pub fn from_slice(permissions: &[Permission]) -> Self {
        let mut set = HashSet::new();
        for &p in permissions {
            set.insert(p);
        }
        Self { permissions: set }
    }

    /// Add a permission to the set.
    pub fn add(&mut self, permission: Permission) {
        self.permissions.insert(permission);
    }

    /// Remove a permission from the set.
    pub fn remove(&mut self, permission: Permission) {
        self.permissions.remove(&permission);
    }

    /// Check if set contains a specific permission.
    pub fn has(&self, permission: Permission) -> bool {
        self.permissions.contains(&permission)
    }

    /// Check if set contains all permissions present in another PermissionSet.
    pub fn contains_all(&self, required: &PermissionSet) -> bool {
        required.permissions.is_subset(&self.permissions)
    }

    /// Access reference to underlying HashSet.
    pub fn permissions(&self) -> &HashSet<Permission> {
        &self.permissions
    }

    /// Number of permissions in set.
    pub fn len(&self) -> usize {
        self.permissions.len()
    }

    /// Check if permission set is empty.
    pub fn is_empty(&self) -> bool {
        self.permissions.is_empty()
    }
}

impl std::fmt::Display for PermissionSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let perms: Vec<String> = self.permissions.iter().map(|p| p.to_string()).collect();
        write!(f, "[{}]", perms.join(", "))
    }
}
