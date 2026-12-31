//! T1 Policy Service: signed attenuable capability tokens, revocation epochs,
//! Rule-of-Two enforcement, and signed policy bundles for T2 (§7.2, §8.3, §10, §22).

pub mod safety;

use std::collections::{BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use quartz_core::ContentDigest;
use quartz_identity::AuthenticationContext;
use quartz_resource::ResourceBudget;
use quartz_types::{
    ControlEnforcement, DomainId, ErrorClass, GrantId, ObjectGeneration, PrincipalId, QuartzError,
    QuartzResult, RevocationEpoch, SecurityTier, TrustClass,
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// Explicitly typed capability operations (§10, §12.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CapabilityOp {
    DomainCreate,
    DomainStart,
    DomainInspect,
    DomainSuspend,
    DomainResume,
    DomainDestroy,
    WorkspaceRead,
    WorkspaceWrite,
    ShellExecute,
    NetworkEgress,
    SecretUse,
    PolicyAdmin,
}

/// Key protection level (§7.2, §10.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyProtection {
    /// Development software-held key; UI must report degraded key protection.
    Software,
    /// Hardware-backed key (TPM / HSM).
    Hardware,
}

/// Attenuation-only caveat appended to a capability token (§8.3, §10, INV-06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Caveat {
    /// Restrict permitted operations to the intersection with this set.
    AllowedOps(BTreeSet<CapabilityOp>),
    /// Restrict token to a single DomainId.
    ScopedDomain(DomainId),
    /// Restrict token to a specific Domain generation.
    ScopedDomainGeneration(ObjectGeneration),
    /// Shorten token expiration (effective expiry is min of all deadlines).
    ExpiresAt(DateTime<Utc>),
    /// Require explicit human approval digest before commit.
    RequireHumanApproval,
}

/// Signed, attenuable capability token (§8.3, §10).
/// Only T1 (`PolicyService`) can mint a root token; holders can only append caveats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityToken {
    pub grant_id: GrantId,
    pub principal_id: PrincipalId,
    pub root_ops: BTreeSet<CapabilityOp>,
    pub issued_at: DateTime<Utc>,
    pub root_expires_at: DateTime<Utc>,
    pub policy_generation: ObjectGeneration,
    pub global_epoch: RevocationEpoch,
    pub domain_scope: Option<DomainId>,
    pub domain_epoch: Option<RevocationEpoch>,
    pub key_protection: KeyProtection,
    /// Only the terminal MAC is transmitted, including on attenuated tokens.
    pub attenuation_tag: [u8; 32],
    /// Attenuation chain: holders may append caveats, never remove them.
    pub caveats: Vec<Caveat>,
}

#[derive(Serialize)]
struct RootTokenPreimage<'a> {
    grant_id: GrantId,
    principal_id: PrincipalId,
    root_ops: &'a BTreeSet<CapabilityOp>,
    issued_at: DateTime<Utc>,
    root_expires_at: DateTime<Utc>,
    policy_generation: ObjectGeneration,
    global_epoch: RevocationEpoch,
    domain_scope: Option<DomainId>,
    domain_epoch: Option<RevocationEpoch>,
    key_protection: KeyProtection,
}

type CapabilityMac = Hmac<Sha256>;

fn mac(key: &[u8; 32], message: &[u8]) -> CapabilityMac {
    let mut mac = CapabilityMac::new_from_slice(key).expect("SHA-256 HMAC accepts 32-byte keys");
    mac.update(message);
    mac
}

fn caveat_mac(key: &[u8; 32], caveat: &Caveat) -> CapabilityMac {
    // All variants contain only JSON-representable scalar types or sorted sets.
    let bytes = serde_json::to_vec(caveat).expect("caveat serializes to JSON");
    mac(key, &bytes)
}

impl CapabilityToken {
    /// Attenuate this token by appending a caveat (§8.3, INV-06).
    /// Attenuation can NEVER expand the permitted operation set or extend lifetime.
    pub fn attenuate(&self, caveat: Caveat) -> Self {
        let mut next = self.clone();
        next.attenuation_tag = caveat_mac(&self.attenuation_tag, &caveat)
            .finalize()
            .into_bytes()
            .into();
        next.caveats.push(caveat);
        next
    }

    /// Compute the effective set of permitted operations after applying all caveats.
    pub fn effective_ops(&self) -> BTreeSet<CapabilityOp> {
        let mut ops = self.root_ops.clone();
        for caveat in &self.caveats {
            if let Caveat::AllowedOps(allowed) = caveat {
                ops = ops.intersection(allowed).copied().collect();
            }
        }
        ops
    }

    /// Compute the effective expiration timestamp (minimum of root and all caveat expiries).
    pub fn effective_expiry(&self) -> DateTime<Utc> {
        let mut exp = self.root_expires_at;
        for caveat in &self.caveats {
            if let Caveat::ExpiresAt(t) = caveat
                && *t < exp
            {
                exp = *t;
            }
        }
        exp
    }
}

/// Signed policy bundle passed from T1 -> T2 for privileged enforcement (§7.2, §10, INV-02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicyBundle {
    pub domain_id: DomainId,
    pub domain_generation: ObjectGeneration,
    pub policy_generation: ObjectGeneration,
    pub global_epoch: RevocationEpoch,
    pub domain_epoch: RevocationEpoch,
    pub requested_tier: SecurityTier,
    pub budget: ResourceBudget,
    pub allow_network_egress: bool,
    pub key_protection: KeyProtection,
    pub control_expectations: Vec<(String, ControlEnforcement)>,
    pub bundle_digest: ContentDigest,
    pub signature_hex: String,
}

/// Rule-of-Two check (§22, INV-25): an execution MUST NOT simultaneously hold more than two of:
/// (a) private/sensitive data access, (b) processing EXTERNAL/untrusted content,
/// (c) external communication or irreversible action — without explicit human approval.
pub fn check_rule_of_two(
    has_private_data: bool,
    input_trust: TrustClass,
    has_external_or_irreversible_egress: bool,
    human_approved: bool,
) -> QuartzResult<()> {
    let processes_external = matches!(input_trust, TrustClass::External | TrustClass::Model);
    let count = usize::from(has_private_data)
        + usize::from(processes_external)
        + usize::from(has_external_or_irreversible_egress);

    if count > 2 && !human_approved {
        return Err(QuartzError::new(
            ErrorClass::Unauthorized,
            "Rule of Two violated: private data + external/model content + external egress requires explicit human approval",
        ));
    }
    Ok(())
}

/// T1 Policy Service: owns capability minting, verification, revocation epochs, and bundle signing (§7.2).
pub struct PolicyService {
    signing_key: SigningKey,
    capability_key: [u8; 32],
    key_protection: KeyProtection,
    policy_generation: ObjectGeneration,
    global_epoch: RevocationEpoch,
    domain_epochs: HashMap<DomainId, RevocationEpoch>,
    revoked_grants: HashSet<GrantId>,
}

impl PolicyService {
    /// Create a new T1 Policy Service with a development software-held key (§7.2).
    pub fn new_software() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let mut capability_key = [0u8; 32];
        OsRng.fill_bytes(&mut capability_key);
        Self {
            capability_key,
            signing_key,
            key_protection: KeyProtection::Software,
            policy_generation: ObjectGeneration::INITIAL,
            global_epoch: RevocationEpoch::INITIAL,
            domain_epochs: HashMap::new(),
            revoked_grants: HashSet::new(),
        }
    }

    pub fn from_signing_key_bytes(bytes: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(bytes);
        let mut capability_key = [0u8; 32];
        OsRng.fill_bytes(&mut capability_key);
        Self {
            capability_key,
            signing_key,
            key_protection: KeyProtection::Software,
            policy_generation: ObjectGeneration::INITIAL,
            global_epoch: RevocationEpoch::INITIAL,
            domain_epochs: HashMap::new(),
            revoked_grants: HashSet::new(),
        }
    }

    pub fn signing_key_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn sign_raw_hex(&self, msg: &[u8]) -> String {
        let sig = self.signing_key.sign(msg);
        sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn key_protection(&self) -> KeyProtection {
        self.key_protection
    }

    pub fn global_epoch(&self) -> RevocationEpoch {
        self.global_epoch
    }

    pub fn domain_epoch(&self, domain_id: DomainId) -> RevocationEpoch {
        self.domain_epochs
            .get(&domain_id)
            .copied()
            .unwrap_or(RevocationEpoch::INITIAL)
    }

    /// Mint a short-lived root capability token (§8.3: runtime tokens measured in minutes).
    pub fn mint_root_token(
        &self,
        principal_id: PrincipalId,
        root_ops: BTreeSet<CapabilityOp>,
        ttl: Duration,
        domain_scope: Option<DomainId>,
    ) -> QuartzResult<CapabilityToken> {
        let grant_id = GrantId::new();
        let issued_at = Utc::now();
        let root_expires_at = issued_at + ttl;
        let domain_epoch = domain_scope.map(|d| self.domain_epoch(d));

        let preimage = RootTokenPreimage {
            grant_id,
            principal_id,
            root_ops: &root_ops,
            issued_at,
            root_expires_at,
            policy_generation: self.policy_generation,
            global_epoch: self.global_epoch,
            domain_scope,
            domain_epoch,
            key_protection: self.key_protection,
        };
        let bytes = serde_json::to_vec(&preimage)
            .map_err(|e| QuartzError::new(ErrorClass::PolicyCompilationFailed, e.to_string()))?;
        let attenuation_tag = mac(&self.capability_key, &bytes)
            .finalize()
            .into_bytes()
            .into();

        Ok(CapabilityToken {
            grant_id,
            principal_id,
            root_ops,
            issued_at,
            root_expires_at,
            policy_generation: self.policy_generation,
            global_epoch: self.global_epoch,
            domain_scope,
            domain_epoch,
            key_protection: self.key_protection,
            attenuation_tag,
            caveats: Vec::new(),
        })
    }

    /// Revoke a specific grant immediately.
    pub fn revoke_grant(&mut self, grant_id: GrantId) {
        self.revoked_grants.insert(grant_id);
    }

    /// Bump global revocation epoch, invalidating all prior tokens (§8.3, INV-17).
    pub fn bump_global_epoch(&mut self) -> RevocationEpoch {
        self.global_epoch = self.global_epoch.next();
        self.global_epoch
    }

    /// Bump per-Domain revocation epoch (§8.3).
    pub fn bump_domain_epoch(&mut self, domain_id: DomainId) -> RevocationEpoch {
        let next = self.domain_epoch(domain_id).next();
        self.domain_epochs.insert(domain_id, next);
        next
    }

    /// Authorize an operation for an authenticated caller using a capability token (§8.2, INV-04).
    /// Must be called both at admission and at commit time for state-mutating operations.
    pub fn authorize(
        &self,
        auth: &AuthenticationContext,
        token: &CapabilityToken,
        op: CapabilityOp,
        target_domain: Option<DomainId>,
        target_generation: Option<ObjectGeneration>,
        human_approved: bool,
    ) -> QuartzResult<()> {
        // 1. Verify token belongs to the authenticated caller principal.
        if token.principal_id != auth.principal_id {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "capability token principal does not match authenticated caller",
            ));
        }

        // 2. Recompute the first-party macaroon chain from the secret T1 root key.
        let preimage = RootTokenPreimage {
            grant_id: token.grant_id,
            principal_id: token.principal_id,
            root_ops: &token.root_ops,
            issued_at: token.issued_at,
            root_expires_at: token.root_expires_at,
            policy_generation: token.policy_generation,
            global_epoch: token.global_epoch,
            domain_scope: token.domain_scope,
            domain_epoch: token.domain_epoch,
            key_protection: token.key_protection,
        };
        let bytes = serde_json::to_vec(&preimage)
            .map_err(|e| QuartzError::new(ErrorClass::PolicyCompilationFailed, e.to_string()))?;
        let mut verifier = mac(&self.capability_key, &bytes);
        for caveat in &token.caveats {
            verifier = caveat_mac(&verifier.finalize().into_bytes().into(), caveat);
        }
        verifier.verify_slice(&token.attenuation_tag).map_err(|_| {
            QuartzError::new(
                ErrorClass::DelegationInvalid,
                "invalid capability authentication tag",
            )
        })?;
        if token.policy_generation != self.policy_generation {
            return Err(QuartzError::new(
                ErrorClass::CapabilityRevoked,
                "obsolete policy generation",
            ));
        }

        // 3. Check explicit grant revocation and global/per-Domain epochs (INV-17).
        if self.revoked_grants.contains(&token.grant_id) {
            return Err(QuartzError::new(
                ErrorClass::CapabilityRevoked,
                "capability grant has been revoked",
            )
            .with_object(token.grant_id.to_string()));
        }
        if token.global_epoch != self.global_epoch {
            return Err(QuartzError::new(
                ErrorClass::CapabilityRevoked,
                "capability token is from an obsolete global revocation epoch",
            ));
        }
        if let Some(dom) = token.domain_scope
            && token.domain_epoch != Some(self.domain_epoch(dom))
        {
            return Err(QuartzError::new(
                ErrorClass::CapabilityRevoked,
                "capability token is from an obsolete domain revocation epoch",
            ));
        }

        // 4. Check effective expiry.
        if Utc::now() > token.effective_expiry() {
            return Err(QuartzError::new(
                ErrorClass::CapabilityExpired,
                "capability token has expired",
            ));
        }

        // 5. Check scope & caveats.
        if let Some(scoped_dom) = token.domain_scope
            && target_domain != Some(scoped_dom)
        {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                "target domain outside token scope",
            ));
        }

        for caveat in &token.caveats {
            match caveat {
                Caveat::ScopedDomain(d) if target_domain != Some(*d) => {
                    return Err(QuartzError::new(
                        ErrorClass::Unauthorized,
                        "target domain denied by caveat",
                    ));
                }
                Caveat::ScopedDomainGeneration(g) if target_generation != Some(*g) => {
                    return Err(QuartzError::new(
                        ErrorClass::GenerationMismatch,
                        "target generation denied by caveat",
                    ));
                }
                Caveat::RequireHumanApproval if !human_approved => {
                    return Err(QuartzError::new(
                        ErrorClass::Unauthorized,
                        "operation requires explicit human approval digest",
                    ));
                }
                _ => {}
            }
        }

        // 6. Check effective operation set.
        if !token.effective_ops().contains(&op) {
            return Err(QuartzError::new(
                ErrorClass::CapabilityMissing,
                format!("operation {op:?} not permitted by effective capability set"),
            ));
        }

        Ok(())
    }

    /// Compile and sign a policy bundle for T2 enforcement (§7.2, §10).
    pub fn compile_policy_bundle(
        &self,
        domain_id: DomainId,
        domain_generation: ObjectGeneration,
        requested_tier: SecurityTier,
        budget: ResourceBudget,
        allow_network_egress: bool,
        control_expectations: Vec<(String, ControlEnforcement)>,
    ) -> QuartzResult<SignedPolicyBundle> {
        let domain_epoch = self.domain_epoch(domain_id);
        let preimage = (
            domain_id,
            domain_generation,
            self.policy_generation,
            self.global_epoch,
            domain_epoch,
            requested_tier,
            &budget,
            allow_network_egress,
            self.key_protection,
            &control_expectations,
        );
        let bundle_digest = ContentDigest::of_canonical(&preimage)?;
        let sig = self.signing_key.sign(bundle_digest.as_hex().as_bytes());

        Ok(SignedPolicyBundle {
            domain_id,
            domain_generation,
            policy_generation: self.policy_generation,
            global_epoch: self.global_epoch,
            domain_epoch,
            requested_tier,
            budget,
            allow_network_egress,
            key_protection: self.key_protection,
            control_expectations,
            bundle_digest,
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }
}

/// Scoped secret record managed by the mediated Secret Service (§6, §7.1, §10.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretRecord {
    pub secret_id: String,
    pub allowed_purposes: Vec<String>,
    pub allowed_destinations: Vec<String>,
    pub provider_disclosure_allowed: bool,
    pub expires_at: Option<DateTime<Utc>>,
    value: String,
}

/// Mediated Secret Service (§6, §7.1, §10.2, INV-04): never exposes raw secrets
/// without a valid `CapabilityOp::SecretUse` authorization, matching purpose,
/// destination allow-list, and non-expired lease.
#[derive(Debug, Default)]
pub struct SecretBroker {
    secrets: HashMap<String, SecretRecord>,
}

impl SecretBroker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn store_secret(
        &mut self,
        secret_id: impl Into<String>,
        value: impl Into<String>,
        allowed_purposes: Vec<String>,
        allowed_destinations: Vec<String>,
        provider_disclosure_allowed: bool,
        expires_at: Option<DateTime<Utc>>,
    ) {
        let id = secret_id.into();
        self.secrets.insert(
            id.clone(),
            SecretRecord {
                secret_id: id,
                allowed_purposes,
                allowed_destinations,
                provider_disclosure_allowed,
                expires_at,
                value: value.into(),
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn release_secret(
        &self,
        policy: &PolicyService,
        auth: &AuthenticationContext,
        token: &CapabilityToken,
        secret_id: &str,
        purpose: &str,
        destination: &str,
        is_external_provider: bool,
    ) -> QuartzResult<&str> {
        policy.authorize(
            auth,
            token,
            CapabilityOp::SecretUse,
            token.domain_scope,
            None,
            false,
        )?;
        let rec = self.secrets.get(secret_id).ok_or_else(|| {
            QuartzError::new(
                ErrorClass::ObjectNotFound,
                format!("secret {secret_id} not found"),
            )
        })?;
        if let Some(exp) = rec.expires_at
            && Utc::now() > exp
        {
            return Err(QuartzError::new(
                ErrorClass::CapabilityExpired,
                format!("secret {secret_id} expired"),
            ));
        }
        if !rec.allowed_purposes.iter().any(|p| p == purpose) {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                format!("secret {secret_id} denied for purpose {purpose}"),
            ));
        }
        if !rec
            .allowed_destinations
            .iter()
            .any(|d| d.eq_ignore_ascii_case(destination))
        {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                format!("secret {secret_id} denied for destination {destination}"),
            ));
        }
        if is_external_provider && !rec.provider_disclosure_allowed {
            return Err(QuartzError::new(
                ErrorClass::Unauthorized,
                format!("secret {secret_id} cannot be disclosed to external providers"),
            ));
        }
        Ok(&rec.value)
    }
}
