// Copyright Contributors to the OpenCue Project
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
// in compliance with the License. You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software distributed under the License
// is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
// or implied. See the License for the specific language governing permissions and limitations under
// the License.

/// Implement Rqd modules for rqd.proto's interfaces
use crate::{
    config::CONFIG,
    frame::manager::{self},
};

use opencue_proto::rqd::{
    rqd_interface_server::RqdInterfaceServer, running_frame_server::RunningFrameServer,
};
#[cfg(not(windows))]
use pnet::ipnetwork::IpNetwork;
use rqd_servant::{MachineImpl, RqdServant};
use running_frame_servant::RunningFrameServant;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tonic::{transport::Server, Request};
use tracing::{info, warn};

pub mod rqd_servant;
pub mod running_frame_servant;

pub type Result<T> = core::result::Result<T, tonic::Status>;

/// Determines the IPv4 address to bind to based on the provided interface name.
#[allow(clippy::result_large_err)]
#[cfg(not(windows))]
fn get_ip_for_interface(rqd_interface: Option<String>) -> Result<Ipv4Addr> {
    match rqd_interface {
        None => Ok(Ipv4Addr::new(0, 0, 0, 0)),
        Some(rqd_interface) => {
            let interface = pnet::datalink::interfaces()
                .into_iter()
                .find(|interface| interface.name == rqd_interface)
                .ok_or_else(|| {
                    tonic::Status::unavailable(format!(
                        "Could not find network interface '{}'",
                        rqd_interface
                    ))
                })?;
            // Find V4 interface
            interface
                .ips
                .iter()
                .find_map(|address| match address {
                    IpNetwork::V4(a) => Some(a.ip()),
                    IpNetwork::V6(_) => None,
                })
                .ok_or_else(|| {
                    tonic::Status::unavailable(format!(
                        "Could not find ipv4 network ip for '{}'",
                        rqd_interface
                    ))
                })
        }
    }
}

/// Windows does not currently support binding by interface name; bind to 0.0.0.0 or error.
#[allow(clippy::result_large_err)]
#[cfg(windows)]
fn get_ip_for_interface(rqd_interface: Option<String>) -> Result<Ipv4Addr> {
    match rqd_interface {
        None => Ok(Ipv4Addr::new(0, 0, 0, 0)),
        Some(rqd_interface) => Err(tonic::Status::unavailable(format!(
            "Interface binding by name is not supported on Windows: '{}'",
            rqd_interface
        ))),
    }
}

/// Compare two byte strings without short-circuiting on the first differing byte.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Decide whether a caller may use the grpc server.
///
/// * With a configured token, the caller must present `Bearer <token>`.
/// * Without a token, only loopback peers are accepted, unless `allow_unauthenticated` is set.
#[allow(clippy::result_large_err)]
fn authorize(
    remote_addr: Option<SocketAddr>,
    authorization: Option<&str>,
    token: Option<&str>,
    allow_unauthenticated: bool,
) -> Result<()> {
    match token {
        Some(token) => {
            let presented = authorization
                .and_then(|header| header.strip_prefix("Bearer "))
                .unwrap_or("");
            if constant_time_eq(presented.as_bytes(), token.as_bytes()) {
                Ok(())
            } else {
                Err(tonic::Status::unauthenticated(
                    "Missing or invalid credentials",
                ))
            }
        }
        None if allow_unauthenticated => Ok(()),
        None => match remote_addr {
            Some(addr) if addr.ip().is_loopback() => Ok(()),
            _ => Err(tonic::Status::permission_denied(
                "Remote callers must authenticate",
            )),
        },
    }
}

pub async fn serve(machine: Arc<MachineImpl>) -> Result<()> {
    let ip_address = get_ip_for_interface(CONFIG.grpc.rqd_interface.clone())?;

    let address: SocketAddr = SocketAddr::new(IpAddr::V4(ip_address), CONFIG.grpc.rqd_port);

    let frame_manager = manager::instance()
        .await
        .map_err(|err| tonic::Status::internal(err.to_string()))?;

    let rqd_servant = RqdServant::init(machine, frame_manager);

    let auth_token = CONFIG
        .grpc
        .auth_token
        .clone()
        .filter(|token| !token.is_empty());
    match (&auth_token, CONFIG.grpc.allow_unauthenticated) {
        (Some(_), _) => info!("Grpc server requires bearer token authentication"),
        (None, true) => warn!(
            "Grpc server is accepting UNAUTHENTICATED calls from any peer. Configure grpc.auth_token"
        ),
        (None, false) => warn!(
            "No grpc.auth_token configured: only loopback peers are accepted by the grpc server"
        ),
    }
    let allow_unauthenticated = CONFIG.grpc.allow_unauthenticated;
    let rqd_auth = move |request: Request<()>| -> Result<Request<()>> {
        authorize(
            request.remote_addr(),
            request
                .metadata()
                .get("authorization")
                .and_then(|value| value.to_str().ok()),
            auth_token.as_deref(),
            allow_unauthenticated,
        )?;
        Ok(request)
    };

    Server::builder()
        .add_service(RunningFrameServer::with_interceptor(
            RunningFrameServant {},
            rqd_auth.clone(),
        ))
        .add_service(RqdInterfaceServer::with_interceptor(rqd_servant, rqd_auth))
        .serve(address)
        .await
        .map_err(|err| tonic::Status::from_error(Box::new(err)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn authorize_with_token_requires_matching_bearer() {
        let remote = Some("10.0.0.5:1234".parse().unwrap());
        assert!(authorize(remote, Some("Bearer s3cret"), Some("s3cret"), false).is_ok());
        assert!(authorize(remote, Some("Bearer wrong"), Some("s3cret"), false).is_err());
        assert!(authorize(remote, Some("s3cret"), Some("s3cret"), false).is_err());
        assert!(authorize(remote, None, Some("s3cret"), true).is_err());
    }

    #[test]
    fn authorize_without_token_only_accepts_loopback() {
        let local = Some("127.0.0.1:1234".parse().unwrap());
        let remote = Some("10.0.0.5:1234".parse().unwrap());
        assert!(authorize(local, None, None, false).is_ok());
        assert!(authorize(remote, None, None, false).is_err());
        assert!(authorize(None, None, None, false).is_err());
        assert!(authorize(remote, None, None, true).is_ok());
    }

    #[test]
    fn constant_time_eq_compares_bytes_and_length() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"s3cret", b"s3cret"));
        assert!(!constant_time_eq(b"s3cret", b"s3creT"));
        assert!(!constant_time_eq(b"s3cret", b"s3cre"));
        assert!(!constant_time_eq(b"s3cre", b"s3cret"));
        assert!(!constant_time_eq(b"", b"s3cret"));
    }

    #[test]
    fn authorize_with_token_rejects_with_unauthenticated_status() {
        let remote = Some("10.0.0.5:1234".parse().unwrap());
        let err = authorize(remote, Some("Bearer wrong"), Some("s3cret"), false).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        let err = authorize(remote, None, Some("s3cret"), false).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[test]
    fn authorize_with_token_rejects_malformed_authorization_header() {
        let remote = Some("10.0.0.5:1234".parse().unwrap());
        let headers = [
            "",
            "Bearer",
            "Bearer ",
            "bearer s3cret",
            "Basic s3cret",
            "Bearer  s3cret",
        ];
        for header in headers {
            assert!(
                authorize(remote, Some(header), Some("s3cret"), false).is_err(),
                "header {header:?} should be rejected"
            );
        }
    }

    #[test]
    fn authorize_with_token_does_not_accept_loopback_without_credentials() {
        let local = Some("127.0.0.1:1234".parse().unwrap());
        assert!(authorize(local, None, Some("s3cret"), false).is_err());
        assert!(authorize(local, Some("Bearer s3cret"), Some("s3cret"), false).is_ok());
    }

    #[test]
    fn authorize_without_token_rejects_remote_with_permission_denied() {
        let remote = Some("10.0.0.5:1234".parse().unwrap());
        let err = authorize(remote, None, None, false).unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        let err = authorize(None, None, None, false).unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[test]
    fn authorize_without_token_accepts_ipv6_loopback_only() {
        let local = Some("[::1]:1234".parse().unwrap());
        let remote = Some("[2001:db8::1]:1234".parse().unwrap());
        assert!(authorize(local, None, None, false).is_ok());
        assert!(authorize(remote, None, None, false).is_err());
    }

    #[test]
    fn authorize_without_token_ignores_bearer_header_for_remote_peers() {
        let remote = Some("10.0.0.5:1234".parse().unwrap());
        assert!(authorize(remote, Some("Bearer anything"), None, false).is_err());
    }

    #[test]
    fn get_ip_for_interface_none_should_return_default() {
        // Arrange: No interface name is provided.
        let interface_name = None;

        // Act: Call the function.
        let result = get_ip_for_interface(interface_name);

        // Assert: The result should be Ok and contain the default "any" address.
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), Ipv4Addr::new(0, 0, 0, 0));
    }

    #[test]
    #[cfg(not(windows))]
    fn get_ip_for_interface_non_existent_should_error() {
        // Arrange: A non-existent interface name is provided.
        let interface_name = Some("this-interface-does-not-exist".to_string());

        // Act: Call the function.
        let result = get_ip_for_interface(interface_name);

        // Assert: The result should be an "Unavailable" error.
        assert!(result.is_err());
        let status = result.err().unwrap();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert!(status
            .message()
            .contains("Could not find network interface"));
    }

    #[test]
    #[cfg(windows)]
    fn get_ip_for_interface_non_existent_should_error() {
        // Arrange: A non-existent interface name is provided.
        let interface_name = Some("this-interface-does-not-exist".to_string());

        // Act: Call the function.
        let result = get_ip_for_interface(interface_name);

        // Assert: The result should be an "Unavailable" error.
        assert!(result.is_err());
        let status = result.err().unwrap();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert!(status
            .message()
            .contains("Interface binding by name is not supported on Windows"));
    }

    #[test]
    #[cfg(not(windows))]
    fn get_ip_for_interface_loopback_should_return_localhost_ip() {
        // Arrange: Find the system's loopback interface to make the test environment-agnostic.
        let loopback_interface = pnet::datalink::interfaces()
            .into_iter()
            .find(|iface| iface.is_loopback());

        if let Some(iface) = loopback_interface {
            // Act: Call the function with the found loopback interface name.
            let result = get_ip_for_interface(Some(iface.name));

            // Assert: The result should be Ok and contain the loopback IP (127.0.0.1).
            let ip = result.unwrap_or_else(|e| {
                panic!(
                    "Expected to find an IPv4 for loopback interface, but got an error: {}",
                    e
                )
            });
            assert_eq!(ip, Ipv4Addr::new(127, 0, 0, 1));
        } else {
            // If no loopback interface is found, we skip the test with a message.
            println!("Skipping loopback test: no loopback interface found.");
        }
    }
}
