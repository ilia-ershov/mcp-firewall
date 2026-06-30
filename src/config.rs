use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub require_listed: bool,
    pub review: Option<crate::semantic::Settings>,
    allow_tools: Option<BTreeSet<String>>,
    deny_tools: BTreeSet<String>,
    arguments: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    pub max_pending: usize,
    pub timeout_seconds: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            require_listed: true,
            review: None,
            allow_tools: None,
            deny_tools: BTreeSet::new(),
            arguments: BTreeMap::new(),
            max_pending: 128,
            timeout_seconds: 60,
        }
    }
}

impl Policy {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read policy {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("invalid policy {}", path.display()))
    }

    fn parse(text: &str) -> Result<Self> {
        let policy: Self = toml::from_str(text)?;
        ensure!(
            (1..=1024).contains(&policy.max_pending),
            "max_pending must be 1..1024"
        );
        ensure!(
            (1..=3600).contains(&policy.timeout_seconds),
            "timeout_seconds must be 1..3600"
        );
        if let Some(review) = &policy.review {
            review.validate()?;
        }
        for name in policy
            .deny_tools
            .iter()
            .chain(policy.allow_tools.iter().flatten())
            .chain(policy.arguments.keys())
        {
            ensure!(!name.trim().is_empty(), "empty tool name");
            if policy
                .allow_tools
                .as_ref()
                .is_some_and(|tools| tools.contains(name))
            {
                ensure!(
                    !policy.deny_tools.contains(name),
                    "{name} is both allowed and denied"
                );
            }
        }
        for (name, args) in &policy.arguments {
            ensure!(
                policy.permits(name),
                "argument policy for disabled tool {name}"
            );
            for (key, values) in args {
                ensure!(
                    !key.trim().is_empty() && !values.is_empty(),
                    "empty argument rule for {name}"
                );
            }
        }
        Ok(policy)
    }

    pub fn permits(&self, name: &str) -> bool {
        !self.deny_tools.contains(name)
            && self
                .allow_tools
                .as_ref()
                .is_none_or(|tools| tools.contains(name))
    }

    // A configured tool accepts exactly the declared keys and string values.
    pub fn permits_arguments(&self, name: &str, args: &Value) -> bool {
        let Some(rules) = self.arguments.get(name) else {
            return true;
        };
        args.as_object().map_or(0, |obj| obj.len()) == rules.len()
            && rules
                .iter()
                .all(|(key, values)| args[key].as_str().is_some_and(|s| values.contains(s)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_typos_and_contradictions() {
        for bad in [
            "alow_tools = []",
            "max_pending = 0",
            "timeout_seconds = 3601",
            "allow_tools=['read']\ndeny_tools=['read']",
            "allow_tools=[]\n[arguments.read]\npath=['a']",
            "[arguments.read]\npath=[]",
            "deny_tools=[' ']",
            "[review]\nmodel='example:cloud'",
            "[review]\nmodel='test'\nport=0",
            "[review]\nmodel='test'\ntimeout_ms=60001",
            "[review]\nmodel='test'\nhost='other'",
            "[review]\nmodel=''",
        ] {
            assert!(Policy::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn exact_match_including_argument_names() {
        let policy = Policy::parse(include_str!("../examples/readonly.toml")).unwrap();
        assert!(!policy.permits("other"));
        let tool = "read_text_file";
        assert!(policy.permits(tool));
        assert!(policy.permits_arguments(tool, &json!({"path":"demo_data/config.env"})));
        for args in [
            json!({}),
            json!({"path":"other"}),
            json!({"path":3}),
            json!({"path":"demo_data/config.env","extra":true}),
        ] {
            assert!(!policy.permits_arguments(tool, &args));
        }
        assert!(!Policy::parse("allow_tools=[]").unwrap().permits(tool));
        assert!(
            !Policy::parse("deny_tools=['read_text_file']")
                .unwrap()
                .permits(tool)
        );
    }
}
