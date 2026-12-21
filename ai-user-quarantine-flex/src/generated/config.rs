use serde::Deserialize;
#[derive(Deserialize, Clone, Debug)]
pub struct IssuerProfiles0Config {
    #[serde(alias = "agentClaims")]
    pub agent_claims: Option<Vec<String>>,
    #[serde(alias = "algorithm")]
    pub algorithm: Option<String>,
    #[serde(alias = "alias")]
    pub alias: String,
    #[serde(alias = "issuer")]
    pub issuer: String,
    #[serde(alias = "publicKeyPem")]
    pub public_key_pem: Option<String>,
    #[serde(alias = "userClaims")]
    pub user_claims: Option<Vec<String>>,
}
#[derive(Deserialize, Clone, Debug)]
pub struct QuarantinedUsers0Config {
    #[serde(alias = "agents")]
    pub agents: Option<Vec<String>>,
    #[serde(alias = "exceptAgents")]
    pub except_agents: Option<Vec<String>>,
    #[serde(alias = "incident")]
    pub incident: Option<String>,
    #[serde(alias = "reason")]
    pub reason: Option<String>,
    #[serde(alias = "tools")]
    pub tools: Option<Vec<String>>,
    #[serde(alias = "until")]
    pub until: Option<String>,
    #[serde(alias = "user")]
    pub user: String,
}
#[derive(Deserialize, Clone, Debug)]
pub struct Config {
    #[serde(alias = "allowUnknownIssuers")]
    pub allow_unknown_issuers: Option<bool>,
    #[serde(alias = "auditMode")]
    pub audit_mode: Option<String>,
    #[serde(alias = "autoQuarantineScope")]
    pub auto_quarantine_scope: Option<String>,
    #[serde(alias = "autoQuarantineSeconds")]
    pub auto_quarantine_seconds: Option<i64>,
    #[serde(alias = "caseInsensitiveIds")]
    pub case_insensitive_ids: Option<bool>,
    #[serde(alias = "contactUrl")]
    pub contact_url: Option<String>,
    #[serde(alias = "defaultAgentClaims")]
    pub default_agent_claims: Option<Vec<String>>,
    #[serde(alias = "defaultUserClaims")]
    pub default_user_claims: Option<Vec<String>>,
    #[serde(alias = "denyStatus")]
    pub deny_status: Option<i64>,
    #[serde(alias = "identitySources")]
    pub identity_sources: Option<Vec<String>>,
    #[serde(alias = "issuerProfiles")]
    pub issuer_profiles: Option<Vec<IssuerProfiles0Config>>,
    #[serde(alias = "jwtHeader")]
    pub jwt_header: Option<String>,
    #[serde(alias = "jwtTrust")]
    pub jwt_trust: Option<String>,
    #[serde(alias = "message")]
    pub message: Option<String>,
    #[serde(alias = "mode")]
    pub mode: String,
    #[serde(alias = "neverAutoQuarantine")]
    pub never_auto_quarantine: Option<Vec<String>>,
    #[serde(alias = "notifyAuthorization")]
    pub notify_authorization: Option<String>,
    #[serde(alias = "notifyDedupSeconds")]
    pub notify_dedup_seconds: Option<i64>,
    #[serde(alias = "notifyFormat")]
    pub notify_format: Option<String>,
    #[serde(alias = "notifyIncludeUserId")]
    pub notify_include_user_id: Option<bool>,
    #[serde(alias = "notifyOn")]
    pub notify_on: Option<Vec<String>>,
    #[serde(alias = "notifyPath")]
    pub notify_path: Option<String>,
    #[serde(
        alias = "notifyService",
        default,
        deserialize_with = "pdk::serde::deserialize_service_opt"
    )]
    pub notify_service: Option<pdk::hl::Service>,
    #[serde(alias = "protectedAgents")]
    pub protected_agents: Option<Vec<String>>,
    #[serde(alias = "protocol")]
    pub protocol: Option<String>,
    #[serde(alias = "pseudonymSalt")]
    pub pseudonym_salt: Option<String>,
    #[serde(alias = "pseudonymizeUsers")]
    pub pseudonymize_users: Option<bool>,
    #[serde(alias = "quarantinedUsers")]
    pub quarantined_users: Option<Vec<QuarantinedUsers0Config>>,
    #[serde(alias = "registryAuthorization")]
    pub registry_authorization: Option<String>,
    #[serde(alias = "registryMaxStaleSeconds")]
    pub registry_max_stale_seconds: Option<i64>,
    #[serde(alias = "registryPath")]
    pub registry_path: Option<String>,
    #[serde(alias = "registryPollSeconds")]
    pub registry_poll_seconds: Option<i64>,
    #[serde(
        alias = "registryService",
        default,
        deserialize_with = "pdk::serde::deserialize_service_opt"
    )]
    pub registry_service: Option<pdk::hl::Service>,
    #[serde(alias = "rpcAware")]
    pub rpc_aware: Option<bool>,
    #[serde(alias = "showReason")]
    pub show_reason: Option<bool>,
    #[serde(alias = "strikeHeader")]
    pub strike_header: Option<String>,
    #[serde(alias = "strikeStatusCodes")]
    pub strike_status_codes: Option<Vec<i64>>,
    #[serde(alias = "strikeThreshold")]
    pub strike_threshold: Option<i64>,
    #[serde(alias = "strikeWindowSeconds")]
    pub strike_window_seconds: Option<i64>,
    #[serde(alias = "trustedHeaderClientIds")]
    pub trusted_header_client_ids: Option<Vec<String>>,
    #[serde(alias = "trustedUserHeader")]
    pub trusted_user_header: Option<String>,
    #[serde(alias = "unidentifiedAction")]
    pub unidentified_action: Option<String>,
    #[serde(alias = "untrustedTokenAction")]
    pub untrusted_token_action: Option<String>,
}
#[pdk::hl::entrypoint_flex]
fn init(abi: &dyn pdk::flex_abi::api::FlexAbi) -> Result<(), anyhow::Error> {
    let config: Config = serde_json::from_slice(abi.get_configuration()).map_err(|err| {
        anyhow::anyhow!(
            "Failed to parse configuration (value withheld). Cause: {:?} at line {} column {}",
            err.classify(),
            err.line(),
            err.column()
        )
    })?;
    if config.notify_service.is_some() {
        let service = config.notify_service.unwrap();
        abi.service_create(service)?;
    }
    if config.registry_service.is_some() {
        let service = config.registry_service.unwrap();
        abi.service_create(service)?;
    }
    abi.setup()?;
    Ok(())
}
