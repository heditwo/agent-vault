use super::{Descriptor, user_sid};
use agent_vault_protocol::wipe;
use std::{
    io, mem,
    os::windows::io::AsRawHandle,
    path::{Path, PathBuf},
    ptr::null_mut,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions},
    runtime::Builder,
    time::{sleep, timeout},
};
use windows_sys::Win32::{
    Foundation::{ERROR_PIPE_BUSY, ERROR_SUCCESS, LocalFree},
    Security::{
        Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT},
        EqualSid, GetSecurityDescriptorOwner, OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::SECURITY_ANONYMOUS,
};

pub struct Listener {
    path: PathBuf,
    server: NamedPipeServer,
}

fn instance(path: &Path, first: bool) -> io::Result<NamedPipeServer> {
    let sid = user_sid()?;
    // The protected DACL reserves FILE_CREATE_PIPE_INSTANCE for this user too.
    let descriptor = Descriptor::new(&format!("O:{sid}D:P(A;;GA;;;{sid})"))?;
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    };
    // SAFETY: Both the attributes and their descriptor live through CreateNamedPipeW.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(path, (&raw mut attributes).cast())
    }
}

pub fn bind(path: &Path) -> io::Result<Listener> {
    Ok(Listener { path: path.to_owned(), server: instance(path, true)? })
}

impl axum::serve::Listener for Listener {
    type Io = NamedPipeServer;
    type Addr = ();

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let connected = self.server.connect().await;
            // Keep the name reserved even if the client disconnects or creation fails.
            let next = loop {
                match instance(&self.path, false) {
                    Ok(next) => break next,
                    Err(error) => {
                        eprintln!("Cannot create the next control pipe: {error}");
                        sleep(Duration::from_secs(1)).await;
                    }
                }
            };
            let server = mem::replace(&mut self.server, next);
            match connected {
                Ok(()) => return (server, ()),
                Err(error) => {
                    eprintln!("Cannot accept a control connection: {error}");
                    sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(())
    }
}

fn check_owner(client: &NamedPipeClient) -> io::Result<()> {
    let expected = Descriptor::new(&format!("O:{}", user_sid()?))?;
    let mut user = null_mut();
    let mut defaulted = 0;
    // SAFETY: The descriptor owns the specified SID until after the comparison.
    if unsafe { GetSecurityDescriptorOwner(expected.as_ptr(), &mut user, &mut defaulted) } == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut owner = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: Query the open handle that will carry the request. Both outputs are writable.
    let status = unsafe {
        GetSecurityInfo(
            client.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    // SAFETY: The returned owner belongs to the descriptor that GetSecurityInfo allocated.
    let matches = unsafe {
        let matches = !owner.is_null() && !user.is_null() && EqualSid(owner, user) != 0;
        LocalFree(descriptor);
        matches
    };
    if !matches {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "This user does not own the control pipe."));
    }
    Ok(())
}

async fn send(socket: &Path, head: &[u8], bytes: &[u8]) -> io::Result<NamedPipeClient> {
    let mut client = loop {
        match ClientOptions::new().security_qos_flags(SECURITY_ANONYMOUS).open(socket) {
            Ok(client) => break client,
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                sleep(Duration::from_millis(10)).await
            }
            Err(error) => return Err(error),
        }
    };
    check_owner(&client)?;
    client.write_all(head).await?;
    client.write_all(bytes).await?;
    Ok(client)
}

pub fn exchange(socket: &Path, head: &[u8], bytes: Vec<u8>, limit: Duration) -> io::Result<Vec<u8>> {
    let runtime = Builder::new_current_thread().enable_io().enable_time().build();
    let written = runtime.and_then(|runtime| {
        let client = runtime.block_on(async { timeout(limit, send(socket, head, &bytes)).await })??;
        Ok((runtime, client))
    });
    wipe(bytes);
    let (runtime, mut client) = written?;
    runtime.block_on(async {
        let mut answer = Vec::new();
        timeout(limit, client.read_to_end(&mut answer)).await??;
        Ok(answer)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn one_broker_reserves_the_pipe_across_requests() {
        let path = PathBuf::from(format!(r"\\.\pipe\agent-vault-test-{}", std::process::id()));
        let listener = bind(&path).unwrap();
        assert!(bind(&path).is_err());
        let router = axum::Router::new().route("/state", axum::routing::get(|| async { "ready" }));
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        for _ in 0..2 {
            let socket = path.clone();
            let response = tokio::task::spawn_blocking(move || {
                exchange(
                    &socket,
                    b"GET /state HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    vec![],
                    Duration::from_secs(5),
                )
            })
            .await
            .unwrap()
            .unwrap();
            assert!(response.ends_with(b"\r\n\r\nready"));
            assert!(bind(&path).is_err());
        }
        server.abort();
    }
}
