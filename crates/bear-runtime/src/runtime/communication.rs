use crate::runtime::containment::CapsuleUid;
use sha2::{Digest, Sha256};

const COMMUNICATION_PLAN_DOMAIN: &[u8] = b"BEAR-COMMUNICATION-PLAN-V1";
const MAX_COMMUNICATION_EDGES: usize = 16;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum CommunicationEndpointClass {
    BearRuntime,
    TrustedCapsuleSupervisor,
    UntrustedCapsuleTree,
    HostStateMemory,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum CommunicationEdgeKind {
    LifecycleControl,
    ContextSnapshot,
    CapsuleLocalProcess,
    ResultProposal,
    ProvenanceHostSide,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CommunicationEdge {
    pub source: CommunicationEndpointClass,
    pub source_capsule_uid: Option<CapsuleUid>,
    pub target: CommunicationEndpointClass,
    pub target_capsule_uid: Option<CapsuleUid>,
    pub kind: CommunicationEdgeKind,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CommunicationEdgeRequirement {
    pub source: CommunicationEndpointClass,
    pub target: CommunicationEndpointClass,
    pub kind: CommunicationEdgeKind,
}

impl CommunicationEdgeRequirement {
    pub const fn new(
        source: CommunicationEndpointClass,
        target: CommunicationEndpointClass,
        kind: CommunicationEdgeKind,
    ) -> Self {
        Self {
            source,
            target,
            kind,
        }
    }
}

impl CommunicationEdge {
    fn host_to_host(
        source: CommunicationEndpointClass,
        target: CommunicationEndpointClass,
        kind: CommunicationEdgeKind,
    ) -> Self {
        Self {
            source,
            source_capsule_uid: None,
            target,
            target_capsule_uid: None,
            kind,
        }
    }

    fn host_to_capsule(
        source: CommunicationEndpointClass,
        target: CommunicationEndpointClass,
        capsule_uid: &CapsuleUid,
        kind: CommunicationEdgeKind,
    ) -> Self {
        Self {
            source,
            source_capsule_uid: None,
            target,
            target_capsule_uid: Some(capsule_uid.clone()),
            kind,
        }
    }

    fn capsule_to_host(
        source: CommunicationEndpointClass,
        capsule_uid: &CapsuleUid,
        target: CommunicationEndpointClass,
        kind: CommunicationEdgeKind,
    ) -> Self {
        Self {
            source,
            source_capsule_uid: Some(capsule_uid.clone()),
            target,
            target_capsule_uid: None,
            kind,
        }
    }

    fn capsule_local(capsule_uid: &CapsuleUid, kind: CommunicationEdgeKind) -> Self {
        Self {
            source: CommunicationEndpointClass::UntrustedCapsuleTree,
            source_capsule_uid: Some(capsule_uid.clone()),
            target: CommunicationEndpointClass::UntrustedCapsuleTree,
            target_capsule_uid: Some(capsule_uid.clone()),
            kind,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommunicationPlanError {
    EmptyPlan,
    TooManyEdges,
    EndpointBindingInvalid,
    ForeignCapsuleEndpoint,
    DuplicateEdge,
    EdgeNotAllowed,
    NonCanonicalPlan,
    DigestMismatch,
}

pub const fn communication_reason_code(error: CommunicationPlanError) -> &'static str {
    match error {
        CommunicationPlanError::EmptyPlan => "communication_plan_empty",
        CommunicationPlanError::TooManyEdges => "communication_plan_too_many_edges",
        CommunicationPlanError::EndpointBindingInvalid => "communication_endpoint_binding_invalid",
        CommunicationPlanError::ForeignCapsuleEndpoint => "communication_foreign_capsule_endpoint",
        CommunicationPlanError::DuplicateEdge => "communication_duplicate_edge",
        CommunicationPlanError::EdgeNotAllowed => "communication_edge_not_allowed",
        CommunicationPlanError::NonCanonicalPlan => "communication_plan_noncanonical",
        CommunicationPlanError::DigestMismatch => "communication_plan_digest_mismatch",
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerCommunicationPlan {
    pub capsule_uid: CapsuleUid,
    pub edges: Vec<CommunicationEdge>,
    pub plan_digest: String,
}

impl WorkerCommunicationPlan {
    pub fn strict_for_capsule(capsule_uid: &CapsuleUid) -> Self {
        let edges = strict_edges(capsule_uid);
        let plan_digest = digest_plan(capsule_uid, &edges);

        Self {
            capsule_uid: capsule_uid.clone(),
            edges,
            plan_digest,
        }
    }

    pub fn validate_strict(&self) -> Result<(), CommunicationPlanError> {
        if self.edges.is_empty() {
            return Err(CommunicationPlanError::EmptyPlan);
        }
        if self.edges.len() > MAX_COMMUNICATION_EDGES {
            return Err(CommunicationPlanError::TooManyEdges);
        }

        let mut seen = std::collections::BTreeSet::new();
        for edge in &self.edges {
            validate_endpoint_binding(
                edge.source,
                edge.source_capsule_uid.as_ref(),
                &self.capsule_uid,
            )?;
            validate_endpoint_binding(
                edge.target,
                edge.target_capsule_uid.as_ref(),
                &self.capsule_uid,
            )?;

            if !seen.insert(edge.clone()) {
                return Err(CommunicationPlanError::DuplicateEdge);
            }
            if !allowed_edge(edge) {
                return Err(CommunicationPlanError::EdgeNotAllowed);
            }
        }

        if self.edges != strict_edges(&self.capsule_uid) {
            return Err(CommunicationPlanError::NonCanonicalPlan);
        }

        if self.plan_digest != self.recompute_digest() {
            return Err(CommunicationPlanError::DigestMismatch);
        }

        Ok(())
    }

    pub fn allows_requirement(&self, requirement: &CommunicationEdgeRequirement) -> bool {
        if self.validate_strict().is_err() {
            return false;
        }

        self.edges.iter().any(|edge| {
            edge.source == requirement.source
                && edge.target == requirement.target
                && edge.kind == requirement.kind
        })
    }

    pub(crate) fn recompute_digest(&self) -> String {
        digest_plan(&self.capsule_uid, &self.edges)
    }
}

fn validate_endpoint_binding(
    class: CommunicationEndpointClass,
    capsule_uid: Option<&CapsuleUid>,
    expected_capsule_uid: &CapsuleUid,
) -> Result<(), CommunicationPlanError> {
    match class {
        CommunicationEndpointClass::BearRuntime | CommunicationEndpointClass::HostStateMemory => {
            if capsule_uid.is_some() {
                return Err(CommunicationPlanError::EndpointBindingInvalid);
            }
        }
        CommunicationEndpointClass::TrustedCapsuleSupervisor
        | CommunicationEndpointClass::UntrustedCapsuleTree => {
            let actual = capsule_uid.ok_or(CommunicationPlanError::EndpointBindingInvalid)?;
            if actual != expected_capsule_uid {
                return Err(CommunicationPlanError::ForeignCapsuleEndpoint);
            }
        }
    }

    Ok(())
}

fn allowed_edge(edge: &CommunicationEdge) -> bool {
    matches!(
        (edge.source, edge.target, edge.kind),
        (
            CommunicationEndpointClass::BearRuntime,
            CommunicationEndpointClass::TrustedCapsuleSupervisor,
            CommunicationEdgeKind::LifecycleControl,
        ) | (
            CommunicationEndpointClass::HostStateMemory,
            CommunicationEndpointClass::BearRuntime,
            CommunicationEdgeKind::ContextSnapshot,
        ) | (
            CommunicationEndpointClass::BearRuntime,
            CommunicationEndpointClass::UntrustedCapsuleTree,
            CommunicationEdgeKind::ContextSnapshot,
        ) | (
            CommunicationEndpointClass::UntrustedCapsuleTree,
            CommunicationEndpointClass::UntrustedCapsuleTree,
            CommunicationEdgeKind::CapsuleLocalProcess,
        ) | (
            CommunicationEndpointClass::UntrustedCapsuleTree,
            CommunicationEndpointClass::BearRuntime,
            CommunicationEdgeKind::ResultProposal,
        ) | (
            CommunicationEndpointClass::BearRuntime,
            CommunicationEndpointClass::HostStateMemory,
            CommunicationEdgeKind::ProvenanceHostSide,
        )
    )
}

fn strict_edges(capsule_uid: &CapsuleUid) -> Vec<CommunicationEdge> {
    vec![
        CommunicationEdge::host_to_capsule(
            CommunicationEndpointClass::BearRuntime,
            CommunicationEndpointClass::TrustedCapsuleSupervisor,
            capsule_uid,
            CommunicationEdgeKind::LifecycleControl,
        ),
        CommunicationEdge::host_to_host(
            CommunicationEndpointClass::HostStateMemory,
            CommunicationEndpointClass::BearRuntime,
            CommunicationEdgeKind::ContextSnapshot,
        ),
        CommunicationEdge::host_to_capsule(
            CommunicationEndpointClass::BearRuntime,
            CommunicationEndpointClass::UntrustedCapsuleTree,
            capsule_uid,
            CommunicationEdgeKind::ContextSnapshot,
        ),
        CommunicationEdge::capsule_local(capsule_uid, CommunicationEdgeKind::CapsuleLocalProcess),
        CommunicationEdge::capsule_to_host(
            CommunicationEndpointClass::UntrustedCapsuleTree,
            capsule_uid,
            CommunicationEndpointClass::BearRuntime,
            CommunicationEdgeKind::ResultProposal,
        ),
        CommunicationEdge::host_to_host(
            CommunicationEndpointClass::BearRuntime,
            CommunicationEndpointClass::HostStateMemory,
            CommunicationEdgeKind::ProvenanceHostSide,
        ),
    ]
}

fn digest_plan(capsule_uid: &CapsuleUid, edges: &[CommunicationEdge]) -> String {
    let mut bytes = Vec::new();
    push_field(&mut bytes, COMMUNICATION_PLAN_DOMAIN);
    push_field(&mut bytes, capsule_uid.as_str().as_bytes());
    push_u64(&mut bytes, edges.len() as u64);

    for edge in edges {
        push_field(&mut bytes, endpoint_tag(edge.source));
        push_optional_capsule(&mut bytes, edge.source_capsule_uid.as_ref());
        push_field(&mut bytes, endpoint_tag(edge.target));
        push_optional_capsule(&mut bytes, edge.target_capsule_uid.as_ref());
        push_field(&mut bytes, edge_kind_tag(edge.kind));
    }

    to_lower_hex(&Sha256::digest(bytes))
}

fn endpoint_tag(endpoint: CommunicationEndpointClass) -> &'static [u8] {
    match endpoint {
        CommunicationEndpointClass::BearRuntime => b"bear-runtime",
        CommunicationEndpointClass::TrustedCapsuleSupervisor => b"trusted-capsule-supervisor",
        CommunicationEndpointClass::UntrustedCapsuleTree => b"untrusted-capsule-tree",
        CommunicationEndpointClass::HostStateMemory => b"host-statememory",
    }
}

fn edge_kind_tag(kind: CommunicationEdgeKind) -> &'static [u8] {
    match kind {
        CommunicationEdgeKind::LifecycleControl => b"lifecycle-control",
        CommunicationEdgeKind::ContextSnapshot => b"context-snapshot",
        CommunicationEdgeKind::CapsuleLocalProcess => b"capsule-local-process",
        CommunicationEdgeKind::ResultProposal => b"result-proposal",
        CommunicationEdgeKind::ProvenanceHostSide => b"provenance-host-side",
    }
}

fn push_optional_capsule(output: &mut Vec<u8>, capsule_uid: Option<&CapsuleUid>) {
    match capsule_uid {
        Some(capsule_uid) => {
            output.push(1);
            push_field(output, capsule_uid.as_str().as_bytes());
        }
        None => output.push(0),
    }
}

fn push_field(output: &mut Vec<u8>, value: &[u8]) {
    push_u64(output, value.len() as u64);
    output.extend_from_slice(value);
}

fn push_u64(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);

    for &byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }

    output
}
