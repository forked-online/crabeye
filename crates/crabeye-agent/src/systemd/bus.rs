//! zbus proxies for `org.freedesktop.systemd1` and the socket connect that maps
//! errno values to capability states.

use std::path::Path;
use std::time::Duration;

use zbus::connection::AuthMechanism;
use zbus::{Connection, OwnedObjectPath};

/// `ListUnits` row: name, description, load, active, sub, following, unit path,
/// job id, job type, job path.
pub type UnitRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    OwnedObjectPath,
    u32,
    String,
    OwnedObjectPath,
);

#[zbus::proxy(
    interface = "org.freedesktop.systemd1.Manager",
    default_service = "org.freedesktop.systemd1",
    default_path = "/org/freedesktop/systemd1"
)]
pub trait Manager {
    fn list_units(&self) -> zbus::Result<Vec<UnitRow>>;
    fn list_units_by_patterns(
        &self,
        states: &[&str],
        patterns: &[&str],
    ) -> zbus::Result<Vec<UnitRow>>;
    fn subscribe(&self) -> zbus::Result<()>;
    /// Path of a unit, loading it from disk if needed (systemd answers a
    /// `not-found` unit rather than an error for an unknown name).
    fn load_unit(&self, name: &str) -> zbus::Result<OwnedObjectPath>;
    fn start_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
    fn stop_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
    fn restart_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
    fn reload_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;

    #[zbus(signal)]
    fn unit_new(&self, id: String, unit: OwnedObjectPath) -> zbus::Result<()>;
    #[zbus(signal)]
    fn unit_removed(&self, id: String, unit: OwnedObjectPath) -> zbus::Result<()>;
    #[zbus(signal)]
    fn job_removed(
        &self,
        id: u32,
        job: OwnedObjectPath,
        unit: String,
        result: String,
    ) -> zbus::Result<()>;

    #[zbus(property)]
    fn version(&self) -> zbus::Result<String>;
}

#[zbus::proxy(
    interface = "org.freedesktop.systemd1.Unit",
    default_service = "org.freedesktop.systemd1"
)]
pub trait Unit {
    #[zbus(property)]
    fn unit_file_state(&self) -> zbus::Result<String>;
    /// Microseconds since the epoch; 0 when never entered.
    #[zbus(property)]
    fn active_enter_timestamp(&self) -> zbus::Result<u64>;
}

#[zbus::proxy(
    interface = "org.freedesktop.systemd1.Service",
    default_service = "org.freedesktop.systemd1"
)]
pub trait Service {
    #[zbus(property, name = "MainPID")]
    fn main_pid(&self) -> zbus::Result<u32>;
}

/// Why a bus socket could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectFailure {
    /// No socket file at the path.
    Missing,
    /// `EACCES` on the socket, or the bus refused our credentials.
    Denied(String),
    /// Anything else (`ECONNREFUSED`, timeout, protocol error).
    Unusable(String),
}

/// Connect to a bus socket as this process (EXTERNAL auth only, never a
/// cookie or anonymous login) and say `Hello`.
pub async fn connect(path: &Path, timeout: Duration) -> Result<Connection, ConnectFailure> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(ConnectFailure::Missing),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(ConnectFailure::Denied(format!("{}: {e}", path.display())))
        }
        _ => {}
    }
    let stream = match tokio::time::timeout(timeout, tokio::net::UnixStream::connect(path)).await
    {
        Err(_) => {
            return Err(ConnectFailure::Unusable(format!(
                "{}: connect timed out",
                path.display()
            )))
        }
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(ConnectFailure::Denied(format!("{}: {e}", path.display())))
        }
        Ok(Err(e)) => return Err(ConnectFailure::Unusable(format!("{}: {e}", path.display()))),
        Ok(Ok(s)) => s,
    };
    let std_stream = stream
        .into_std()
        .map_err(|e| ConnectFailure::Unusable(format!("{}: {e}", path.display())))?;
    let build = zbus::connection::Builder::unix_stream(std_stream)
        .auth_mechanism(AuthMechanism::External)
        .build();
    match tokio::time::timeout(timeout, build).await {
        Err(_) => Err(ConnectFailure::Unusable(format!(
            "{}: D-Bus handshake timed out",
            path.display()
        ))),
        Ok(Ok(conn)) => Ok(conn),
        Ok(Err(zbus::Error::Handshake(e))) => Err(ConnectFailure::Denied(format!(
            "{}: the bus rejected this agent's credentials ({e})",
            path.display()
        ))),
        Ok(Err(zbus::Error::InputOutput(e))) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            Err(ConnectFailure::Denied(format!("{}: {e}", path.display())))
        }
        Ok(Err(e)) => Err(ConnectFailure::Unusable(format!("{}: {e}", path.display()))),
    }
}

/// True for the D-Bus errors that mean "polkit or the bus policy said no".
pub fn is_access_denied(e: &zbus::Error) -> bool {
    match e {
        zbus::Error::FDO(f) => matches!(
            **f,
            zbus::fdo::Error::AccessDenied(_) | zbus::fdo::Error::InteractiveAuthorizationRequired(_)
        ),
        zbus::Error::MethodError(name, _, _) => {
            let n = name.as_str();
            n.ends_with(".AccessDenied") || n.ends_with(".InteractiveAuthorizationRequired")
        }
        _ => false,
    }
}

/// True when the method does not exist on this systemd (old versions).
pub fn is_unknown_method(e: &zbus::Error) -> bool {
    match e {
        zbus::Error::FDO(f) => matches!(**f, zbus::fdo::Error::UnknownMethod(_)),
        zbus::Error::MethodError(name, _, _) => name.as_str().ends_with(".UnknownMethod"),
        _ => false,
    }
}

/// True for `org.freedesktop.systemd1.NoSuchUnit`.
pub fn is_no_such_unit(e: &zbus::Error) -> bool {
    match e {
        zbus::Error::MethodError(name, _, _) => name.as_str().ends_with(".NoSuchUnit"),
        _ => false,
    }
}

/// The D-Bus error name and text, for audit messages.
pub fn describe(e: &zbus::Error) -> String {
    match e {
        zbus::Error::MethodError(name, Some(text), _) => format!("{}: {text}", name.as_str()),
        zbus::Error::MethodError(name, None, _) => name.as_str().to_string(),
        other => other.to_string(),
    }
}
