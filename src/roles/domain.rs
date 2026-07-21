use std::fmt;

use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Role {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub is_system: bool,
    pub permissions: Vec<PermissionCode>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct PermissionCode(String);

#[derive(Clone, Debug, Error, Eq, PartialEq)]
#[error("permission code must match <resource>:<action>")]
pub struct InvalidPermissionCode;

impl PermissionCode {
    /// Builds a canonical permission code such as `users:read`.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPermissionCode`] when either component is missing or
    /// contains characters outside lowercase ASCII letters, digits and `_`.
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidPermissionCode> {
        let value = value.into();
        let mut components = value.split(':');
        let resource = components.next().unwrap_or_default();
        let action = components.next().unwrap_or_default();

        if components.next().is_some()
            || !is_valid_component(resource)
            || !is_valid_component(action)
        {
            return Err(InvalidPermissionCode);
        }

        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PermissionCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

fn is_valid_component(value: &str) -> bool {
    let mut characters = value.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase())
        && characters.all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
        })
}

#[cfg(test)]
mod tests {
    use super::PermissionCode;

    #[test]
    fn validates_permission_codes() {
        assert!(PermissionCode::new("users:readall").is_ok());
        assert!(PermissionCode::new("Users:read").is_err());
        assert!(PermissionCode::new("users").is_err());
        assert!(PermissionCode::new("users:read:all").is_err());
    }
}
