use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_REGISTRY_INSTANCE: AtomicU64 = AtomicU64::new(1);
static NEXT_REQUESTER_UID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RequesterUid(String);

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RequesterInstanceUid(String);

impl RequesterUid {
    pub fn from_raw(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl RequesterInstanceUid {
    pub fn from_raw(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequesterIdentityError {
    DuplicateRequesterUid,
    ParentNotFound,
    WorkerRequiresServiceParent,
    TaskRequiresWorkerParent,
    EmptyDisplayName,
    DisplayNameContainsControl,
    DisplayNameTooLong,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequesterKind {
    Service,
    Worker,
    Task,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequesterIdentity {
    pub requester_uid: RequesterUid,
    pub instance_uid: RequesterInstanceUid,
    pub kind: RequesterKind,
    pub parent_requester_uid: Option<RequesterUid>,
    pub display_name: String,
}

pub struct RequesterIdentityRegistry {
    registry_instance: u64,
    next_uid: u64,
    identities: HashMap<RequesterUid, RequesterIdentity>,
}

impl Default for RequesterIdentityRegistry {
    fn default() -> Self {
        Self {
            registry_instance: NEXT_REGISTRY_INSTANCE.fetch_add(1, Ordering::Relaxed),
            next_uid: 0,
            identities: HashMap::new(),
        }
    }
}

impl RequesterIdentityRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, requester_uid: &RequesterUid) -> Option<&RequesterIdentity> {
        self.identities.get(requester_uid)
    }

    pub fn services(&self) -> impl Iterator<Item = &RequesterIdentity> {
        self.identities
            .values()
            .filter(|id| id.kind == RequesterKind::Service)
    }

    /// Resolve a legacy service name only when it identifies exactly one
    /// BEAR-owned service identity. Ambiguity fails closed.
    pub fn service_by_display_name(&self, display_name: &str) -> Option<&RequesterIdentity> {
        let mut matches = self
            .services()
            .filter(|identity| identity.display_name == display_name);
        let identity = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(identity)
    }

    pub fn descendants_and_self(
        &self,
        root_uid: &RequesterUid,
    ) -> std::collections::HashSet<RequesterUid> {
        let mut result = std::collections::HashSet::new();
        result.insert(root_uid.clone());
        let mut queue = vec![root_uid.clone()];
        while let Some(current) = queue.pop() {
            for identity in self.identities.values() {
                if identity.parent_requester_uid.as_ref() == Some(&current) {
                    if result.insert(identity.requester_uid.clone()) {
                        queue.push(identity.requester_uid.clone());
                    }
                }
            }
        }
        result
    }

    pub fn restore_service(
        &mut self,
        requester_uid: RequesterUid,
        display_name: &str,
    ) -> Result<RequesterIdentity, RequesterIdentityError> {
        if display_name.is_empty() {
            return Err(RequesterIdentityError::EmptyDisplayName);
        }

        if display_name.chars().any(|ch| ch.is_ascii_control()) {
            return Err(RequesterIdentityError::DisplayNameContainsControl);
        }

        if display_name.len() > 128 {
            return Err(RequesterIdentityError::DisplayNameTooLong);
        }

        self.next_uid += 1;

        let instance_uid = RequesterInstanceUid(format!(
            "bear-instance-{}-{}",
            self.registry_instance, self.next_uid
        ));

        let identity = RequesterIdentity {
            requester_uid,
            instance_uid,
            kind: RequesterKind::Service,
            parent_requester_uid: None,
            display_name: display_name.to_string(),
        };

        self.insert_identity(identity)
    }

    pub fn register_service(
        &mut self,
        display_name: &str,
    ) -> Result<RequesterIdentity, RequesterIdentityError> {
        self.register(RequesterKind::Service, None, display_name)
    }

    pub fn register_worker(
        &mut self,
        parent_requester_uid: &RequesterUid,
        display_name: &str,
    ) -> Result<RequesterIdentity, RequesterIdentityError> {
        let Some(parent) = self.identities.get(parent_requester_uid) else {
            return Err(RequesterIdentityError::ParentNotFound);
        };

        if parent.kind != RequesterKind::Service {
            return Err(RequesterIdentityError::WorkerRequiresServiceParent);
        }

        self.register(
            RequesterKind::Worker,
            Some(parent_requester_uid.clone()),
            display_name,
        )
    }

    pub fn register_task(
        &mut self,
        parent_requester_uid: &RequesterUid,
        display_name: &str,
    ) -> Result<RequesterIdentity, RequesterIdentityError> {
        let Some(parent) = self.identities.get(parent_requester_uid) else {
            return Err(RequesterIdentityError::ParentNotFound);
        };

        if parent.kind != RequesterKind::Worker {
            return Err(RequesterIdentityError::TaskRequiresWorkerParent);
        }

        self.register(
            RequesterKind::Task,
            Some(parent_requester_uid.clone()),
            display_name,
        )
    }

    fn register(
        &mut self,
        kind: RequesterKind,
        parent_requester_uid: Option<RequesterUid>,
        display_name: &str,
    ) -> Result<RequesterIdentity, RequesterIdentityError> {
        if display_name.is_empty() {
            return Err(RequesterIdentityError::EmptyDisplayName);
        }

        if display_name.chars().any(|ch| ch.is_ascii_control()) {
            return Err(RequesterIdentityError::DisplayNameContainsControl);
        }

        if display_name.len() > 128 {
            return Err(RequesterIdentityError::DisplayNameTooLong);
        }

        self.next_uid += 1;

        let requester_uid = RequesterUid(format!(
            "bear-requester-{}",
            NEXT_REQUESTER_UID.fetch_add(1, Ordering::Relaxed)
        ));

        let instance_uid = RequesterInstanceUid(format!(
            "bear-instance-{}-{}",
            self.registry_instance, self.next_uid
        ));

        let identity = RequesterIdentity {
            requester_uid: requester_uid.clone(),
            instance_uid,
            kind,
            parent_requester_uid,
            display_name: display_name.to_string(),
        };

        self.insert_identity(identity)
    }

    fn insert_identity(
        &mut self,
        identity: RequesterIdentity,
    ) -> Result<RequesterIdentity, RequesterIdentityError> {
        if self.identities.contains_key(&identity.requester_uid) {
            return Err(RequesterIdentityError::DuplicateRequesterUid);
        }

        self.identities
            .insert(identity.requester_uid.clone(), identity.clone());

        Ok(identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requester_registry_rejects_duplicate_requester_uid() {
        let mut registry = RequesterIdentityRegistry::new();

        let first = registry.register_service("first-service").unwrap();

        let duplicate = RequesterIdentity {
            requester_uid: first.requester_uid.clone(),
            instance_uid: RequesterInstanceUid("duplicate-instance".to_string()),
            kind: RequesterKind::Service,
            parent_requester_uid: None,
            display_name: "duplicate-service".to_string(),
        };

        let result = registry.insert_identity(duplicate);

        assert_eq!(
            result.unwrap_err(),
            RequesterIdentityError::DuplicateRequesterUid
        );
    }
}
