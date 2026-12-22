//! The persistent policyd client over a real Unix socket.

use std::time::Duration;

use agent_sandbox_core::{PersistentRpcClient, RpcReply, RpcRequest};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    time::timeout,
};

const LIMIT: Duration = Duration::from_secs(5);

const REQUEST: RpcRequest = RpcRequest::SubscribeDecisionGeneration {
    proxy_session: None,
};

async fn accept_request(listener: &UnixListener) -> BufReader<UnixStream> {
    let (stream, _) = listener.accept().await.expect("accept client");
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    stream.read_line(&mut line).await.expect("read request");
    stream
}

async fn answer(stream: &mut BufReader<UnixStream>, generation: u64) -> std::io::Result<()> {
    let reply = RpcReply::DecisionGeneration { generation };
    let line = serde_json::to_string(&reply).expect("reply encodes") + "\n";
    stream.write_all(line.as_bytes()).await
}

#[tokio::test]
async fn a_dropped_request_leaves_no_reply_for_the_next_one() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let socket = directory.path().join("policy.sock");
    let listener = UnixListener::bind(&socket).expect("bind policy socket");
    let mut client = PersistentRpcClient::new(&socket);

    let mut abandoned = tokio::select! {
        reply = client.request(&REQUEST, LIMIT) => panic!("unanswered request returned {reply:?}"),
        stream = accept_request(&listener) => stream,
    };
    // The answer to the dropped request arrives late, if anyone still listens.
    let _ = answer(&mut abandoned, 1).await;

    let (reply, _answered) = timeout(LIMIT, async {
        tokio::join!(client.request(&REQUEST, LIMIT), async {
            let mut stream = accept_request(&listener).await;
            answer(&mut stream, 2).await.expect("answer second request");
            stream
        })
    })
    .await
    .expect("the second request opens its own connection");

    let reply = reply.expect("second request succeeds");
    assert!(
        matches!(reply, RpcReply::DecisionGeneration { generation: 2 }),
        "second request got {reply:?}"
    );
}
