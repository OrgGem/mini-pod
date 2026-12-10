use sandbox_core::{
    normalize_egress_domain, AccelerationPolicy, EgressRule, IsolationMode, NetworkPolicy,
    ResourceBudget, SandboxError, SandboxSpec,
};
use std::time::Duration;

pub fn parse_spawn(
    rest: &[String],
    endpoint_raw: &mut Option<String>,
    json_output: &mut bool,
) -> Result<SandboxSpec, SandboxError> {
    let (spec, _) = parse_spawn_with_operation_id(rest, endpoint_raw, json_output, false)?;
    Ok(spec)
}

pub fn parse_spawn_with_operation_id(
    rest: &[String],
    endpoint_raw: &mut Option<String>,
    json_output: &mut bool,
    allow_operation_id: bool,
) -> Result<(SandboxSpec, Option<String>), SandboxError> {
    let mut isolation = IsolationMode::VmRequired;
    let mut acceleration = AccelerationPolicy::Preferred;
    let mut simple_network: Option<NetworkPolicy> = None;
    let mut allow_rules: Vec<EgressRule> = Vec::new();
    let mut vcpus: u8 = 1;
    let mut ram_mb: u32 = 256;
    let mut rss_mb: Option<u32> = None;
    let mut cpu_millicores: Option<u32> = None;
    let mut disk_mb: u32 = 512;
    let mut storage_mb: u32 = 1024;
    let mut ttl_secs: u64 = 300;
    let mut operation_id: Option<String> = None;

    let mut i = 0usize;
    while i < rest.len() {
        if try_consume_global_flag(rest, &mut i, endpoint_raw, json_output)? {
            i += 1;
            continue;
        }

        let arg = rest[i].as_str();
        let (flag, inline_val) = split_flag(arg);
        match flag {
            "--operation-id" if allow_operation_id => {
                if operation_id.is_some() {
                    return Err(SandboxError::InvalidSpec(
                        "duplicate --operation-id".to_owned(),
                    ));
                }
                operation_id = Some(take_flag_value(rest, &mut i, flag, inline_val)?);
            }
            "--isolation" => {
                let val = take_flag_value(rest, &mut i, flag, inline_val)?;
                isolation = match val.as_str() {
                    "vm" => IsolationMode::VmRequired,
                    "shared-kernel" => IsolationMode::SharedKernelAllowed,
                    other => {
                        return Err(SandboxError::InvalidSpec(format!(
                            "invalid --isolation '{other}'; expected 'vm' or 'shared-kernel'"
                        )));
                    }
                };
            }
            "--accel" => {
                let val = take_flag_value(rest, &mut i, flag, inline_val)?;
                acceleration = match val.as_str() {
                    "required" => AccelerationPolicy::Required,
                    "preferred" => AccelerationPolicy::Preferred,
                    "software" => AccelerationPolicy::SoftwareOnly,
                    other => {
                        return Err(SandboxError::InvalidSpec(format!(
                            "invalid --accel '{other}'; expected 'required', 'preferred', or 'software'"
                        )));
                    }
                };
            }
            "--network" => {
                let val = take_flag_value(rest, &mut i, flag, inline_val)?;
                if let Some(rule_raw) = val.strip_prefix("allow:") {
                    if simple_network.is_some() {
                        return Err(SandboxError::InvalidSpec(
                            "cannot combine '--network allow:...' with another network policy"
                                .to_owned(),
                        ));
                    }
                    allow_rules.push(parse_allow_rule(rule_raw)?);
                } else {
                    if !allow_rules.is_empty() || simple_network.is_some() {
                        return Err(SandboxError::InvalidSpec(
                            "conflicting '--network' policies specified".to_owned(),
                        ));
                    }
                    simple_network = Some(match val.as_str() {
                        "isolated" => NetworkPolicy::Isolated,
                        "internet" => NetworkPolicy::InternetOnly,
                        "unrestricted" => NetworkPolicy::Unrestricted,
                        other => {
                            return Err(SandboxError::InvalidSpec(format!(
                                "invalid --network '{other}'; expected isolated|internet|allow:<domain>:<port>|unrestricted"
                            )));
                        }
                    });
                }
            }
            "--vcpus" => {
                let val = take_flag_value(rest, &mut i, flag, inline_val)?;
                vcpus = parse_int(&val, flag)?;
            }
            "--ram-mb" => {
                let val = take_flag_value(rest, &mut i, flag, inline_val)?;
                ram_mb = parse_int(&val, flag)?;
            }
            "--rss-mb" => {
                let val = take_flag_value(rest, &mut i, flag, inline_val)?;
                rss_mb = Some(parse_int(&val, flag)?);
            }
            "--cpu-millicores" => {
                let val = take_flag_value(rest, &mut i, flag, inline_val)?;
                cpu_millicores = Some(parse_int(&val, flag)?);
            }
            "--disk-mb" => {
                let val = take_flag_value(rest, &mut i, flag, inline_val)?;
                disk_mb = parse_int(&val, flag)?;
            }
            "--storage-mb" => {
                let val = take_flag_value(rest, &mut i, flag, inline_val)?;
                storage_mb = parse_int(&val, flag)?;
            }
            "--ttl-secs" => {
                let val = take_flag_value(rest, &mut i, flag, inline_val)?;
                ttl_secs = parse_int(&val, flag)?;
            }
            other => {
                return Err(SandboxError::InvalidSpec(format!(
                    "unknown option '{other}' for 'spawn'"
                )));
            }
        }
        i += 1;
    }

    if ttl_secs == 0 {
        return Err(SandboxError::InvalidSpec(
            "--ttl-secs must be greater than zero".to_owned(),
        ));
    }
    if Duration::from_secs(ttl_secs) > sandbox_core::MAX_LEASE_TTL {
        return Err(SandboxError::InvalidSpec(format!(
            "--ttl-secs exceeds maximum allowed duration of {} seconds",
            sandbox_core::MAX_LEASE_TTL.as_secs()
        )));
    }

    let network = if !allow_rules.is_empty() {
        NetworkPolicy::DomainAllowList { rules: allow_rules }
    } else {
        simple_network.unwrap_or(NetworkPolicy::Isolated)
    };

    let spec = SandboxSpec {
        isolation,
        acceleration,
        network,
        budget: ResourceBudget {
            guest_vcpus: vcpus,
            host_cpu_quota_Millicores: cpu_millicores,
            guest_ram_mb: ram_mb,
            host_rss_budget_mb: rss_mb,
            virtual_disk_mb: disk_mb,
            host_storage_budget_mb: storage_mb,
        },
        lease_ttl: Duration::from_secs(ttl_secs),
    };
    spec.validate_for_host_os(std::env::consts::OS)?;
    Ok((spec, operation_id))
}

fn parse_allow_rule(raw: &str) -> Result<EgressRule, SandboxError> {
    let (domain, port_str) = raw.rsplit_once(':').ok_or_else(|| {
        SandboxError::InvalidSpec(format!(
            "invalid allow rule '{raw}'; expected allow:<domain>:<port>"
        ))
    })?;
    let port: u16 = port_str.parse().map_err(|err| {
        SandboxError::InvalidSpec(format!(
            "invalid port '{port_str}' in allow rule '{raw}': {err}"
        ))
    })?;
    if port == 0 {
        return Err(SandboxError::InvalidSpec(
            "egress rule port must be greater than zero".to_owned(),
        ));
    }
    let normalized = normalize_egress_domain(domain)?;
    Ok(EgressRule {
        domain: normalized,
        port,
    })
}

pub fn try_consume_global_flag(
    args: &[String],
    idx: &mut usize,
    endpoint_raw: &mut Option<String>,
    json_output: &mut bool,
) -> Result<bool, SandboxError> {
    let arg = args[*idx].as_str();
    let (flag, inline_val) = split_flag(arg);
    match flag {
        "--json" => {
            if inline_val.is_some() {
                return Err(SandboxError::InvalidSpec(
                    "--json does not take a value".to_owned(),
                ));
            }
            *json_output = true;
            Ok(true)
        }
        "--endpoint" => {
            *endpoint_raw = Some(take_flag_value(args, idx, flag, inline_val)?);
            Ok(true)
        }
        _ => Ok(false),
    }
}

pub fn split_flag(arg: &str) -> (&str, Option<&str>) {
    if arg.starts_with("--") {
        if let Some((k, v)) = arg.split_once('=') {
            return (k, Some(v));
        }
    }
    (arg, None)
}

pub fn take_flag_value(
    args: &[String],
    idx: &mut usize,
    flag: &str,
    inline_val: Option<&str>,
) -> Result<String, SandboxError> {
    if let Some(val) = inline_val {
        return Ok(val.to_owned());
    }
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| SandboxError::InvalidSpec(format!("flag '{flag}' requires a value")))
}

pub fn parse_int<T: std::str::FromStr>(raw: &str, flag: &str) -> Result<T, SandboxError>
where
    T::Err: std::fmt::Display,
{
    raw.parse::<T>().map_err(|err| {
        SandboxError::InvalidSpec(format!("invalid integer '{raw}' for {flag}: {err}"))
    })
}
