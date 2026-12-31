//! Dated capabilities of provider policies. A suite here is an allowed option,
//! not evidence that a handshake chose any of its component algorithms.
use super::{
    meaning::{Reader, Setting, TOO_MUCH},
    names,
};
use std::{collections::HashMap, sync::LazyLock};

struct Policy {
    date: &'static str,
    versions: &'static str,
    suites: &'static str,
    groups: &'static str,
}

static POLICIES: LazyLock<HashMap<&str, Policy>> = LazyLock::new(|| {
    let mut date = "";
    let mut policies = HashMap::new();
    for row in include_str!("../../../knowledge/cloud-tls.txt").lines() {
        if let Some(source) = row.strip_prefix("# ") {
            date = source.split_ascii_whitespace().next().unwrap_or_default();
        } else {
            let mut fields = row.split('|');
            if let (Some(name), Some(versions), Some(suites), Some(groups)) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            {
                policies.insert(
                    name,
                    Policy {
                        date,
                        versions,
                        suites,
                        groups,
                    },
                );
            }
        }
    }
    policies
});

pub(super) fn report(reader: &mut Reader, setting: &Setting, value: &str, field: &str) {
    let Setting {
        shown, line, kind, ..
    } = *setting;
    // Microsoft.Cdn 2025-04-15 uses different spellings than the Front Door table.
    let key = if field == "ciphersuitesettype" {
        match value {
            "TLS12_2023" => "TLSv1.2_2023",
            "TLS12_2022" => "TLSv1.2_2022",
            "Customized" => {
                reader.tls(shown, line);
                return reader.missed(shown, line, "uses a custom Front Door cipher suite set");
            }
            _ => "",
        }
    } else {
        value
    };
    let profile = matches!(
        value,
        "MODERN" | "COMPATIBLE" | "RESTRICTED" | "FIPS_202205"
    );
    // Qualified API Gateway table keys are internal, never user policy names.
    let Some(policy) = POLICIES
        .get(key)
        .filter(|_| !value.contains('@') && profile == (field == "profile"))
        .filter(|policy| match (kind, field) {
            (
                "aws_lb_listener" | "aws_alb_listener" | "AWS::ElasticLoadBalancingV2::Listener",
                "sslpolicy",
            ) => key.starts_with("ELBSecurityPolicy-"),
            (
                "aws_cloudfront_distribution" | "AWS::CloudFront::Distribution",
                "minimumprotocolversion",
            ) => policy.groups == "CloudFront",
            (
                "aws_api_gateway_domain_name"
                | "AWS::ApiGateway::DomainName"
                | "AWS::ApiGateway::DomainNameV2",
                "securitypolicy",
            ) => key.starts_with("SecurityPolicy_"),
            (
                "azurerm_application_gateway" | "Microsoft.Network/applicationGateways",
                "policyname",
            ) => key.starts_with("AppGwSslPolicy"),
            _ => true,
        })
    else {
        reader.tls(shown, line);
        let reason = if matches!(value, "TLS_1_0" | "TLS_1_2") {
            "names a policy whose cipher suites depend on the API Gateway endpoint type"
        } else {
            "names a cloud TLS policy that is not known"
        };
        return reader.missed(shown, line, reason);
    };
    describe(reader, value, shown, line, policy);
}

pub(super) fn gateway(reader: &mut Reader, setting: &Setting, endpoint: &str) -> bool {
    if setting.kind == "AWS::ApiGateway::DomainNameV2" && endpoint != "PRIVATE" {
        return false;
    }
    let value = setting.value;
    let family = match (endpoint, value) {
        ("REGIONAL", "TLS_1_0" | "TLS_1_2") | ("PRIVATE", "TLS_1_2") => "REGIONAL",
        ("EDGE", "TLS_1_0") => "EDGE",
        ("EDGE", "TLS_1_2")
            if matches!(
                setting.kind,
                "AWS::ApiGateway::DomainName" | "aws_api_gateway_domain_name"
            ) =>
        {
            "EDGE"
        }
        _ => return false,
    };
    let Some(policy) = POLICIES.get(format!("{value}@{family}").as_str()) else {
        return false;
    };
    describe(
        reader,
        &format!("{value}, {endpoint}"),
        setting.shown,
        setting.line,
        policy,
    );
    true
}

fn describe(reader: &mut Reader, value: &str, shown: &str, line: u32, policy: &Policy) {
    if reader
        .file
        .budget
        .spend(256 * policy.suites.len())
        .is_none()
    {
        return reader.missed(shown, line, TOO_MUCH);
    }
    let shown = format!("{shown} ({value}, {})", policy.date);
    let tls = reader.tls(&shown, line);
    tls.versions.extend(policy.versions.split(','));
    tls.suites.extend(policy.suites.split(','));
    if policy.groups == "CloudFront" {
        reader.missed(
            &shown,
            line,
            "CloudFront lists groups for the service only (prime256v1, X25519, secp384r1, and for TLS 1.3 only, X25519MLKEM768 and SecP256r1MLKEM768). The groups for this policy are unspecified",
        );
    } else if policy.groups == "-" {
        reader.missed(
            &shown,
            line,
            "the policy table does not specify key exchange groups for this name",
        );
    } else {
        tls.set_groups
            .extend(policy.groups.split(',').filter_map(names::group));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_tls_policy_inventory() {
        assert_eq!(POLICIES.len(), 79);
        for (name, p) in POLICIES.iter() {
            assert_eq!(p.date.len(), 10);
            assert!(
                p.versions
                    .split(',')
                    .all(|v| matches!(v, "1.0" | "1.1" | "1.2" | "1.3" | "SSL 3.0")),
                "{name}"
            );
            assert!(p.suites.split(',').all(|s| s.starts_with("TLS_")), "{name}");
            assert!(
                matches!(p.groups, "-" | "CloudFront")
                    || p.groups.split(',').all(|g| names::group(g).is_some()),
                "{name}"
            );
        }
    }
}
