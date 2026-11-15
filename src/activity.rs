use crate::storage_proto::Admission;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
pub async fn enqueue(admission: &Admission) -> anyhow::Result<()> {
    let socket = std::env::var("KPROXY_ACTIVITY_SOCKET")
        .unwrap_or_else(|_| "/var/run/kproxy-activity.sock".into());
    let body = serde_json::to_vec(
        &serde_json::json!({"request_id":admission.request_id,"namespace_id":admission.namespace_id,"volume_id":admission.volume_id,"access_key_id":admission.access_key_id,"action":admission.action,"key":admission.key,"accepted_unix_ms":SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis()}),
    )?;
    anyhow::ensure!(body.len() <= 8192, "activity metadata too large");
    tokio::time::timeout(Duration::from_secs(5),async{
  let mut stream=UnixStream::connect(socket).await?;
  stream.write_all(format!("POST /accepted HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).as_bytes()).await?;
  stream.write_all(&body).await?;
  let mut response=Vec::new();stream.take(4096).read_to_end(&mut response).await?;
  anyhow::ensure!(response.starts_with(b"HTTP/1.1 204 "),"activity queue rejected request");
  Ok::<_,anyhow::Error>(())
 }).await??;
    Ok(())
}
