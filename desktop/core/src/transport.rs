use tokio::sync::{oneshot, watch};

use crate::provider::{Answer, Transport};
use crate::session::{CtapError, Session};

const KEEPALIVE_CANCEL: u8 = 0x2d;

pub async fn cancelled(mut cancel: watch::Receiver<bool>) {
    if cancel.wait_for(|value| *value).await.is_err() {
        std::future::pending::<()>().await;
    }
}

pub struct Cancellable {
    pub session: Session,
    pub cancel: watch::Receiver<bool>,
}

impl Transport for Cancellable {
    fn exchange(&self, request: Vec<u8>) -> Answer<'_, Result<Vec<u8>, CtapError>> {
        Box::pin(async move {
            if *self.cancel.borrow() {
                return Ok(vec![KEEPALIVE_CANCEL]);
            }
            let (stop, stopped) = oneshot::channel();
            let call = self.session.ctap(request, None, Some(stopped));
            tokio::pin!(call);
            tokio::select! {
                result = &mut call => result,
                _ = cancelled(self.cancel.clone()) => {
                    let _ = stop.send(());
                    call.await
                }
            }
        })
    }
}

impl Transport for Session {
    fn exchange(&self, request: Vec<u8>) -> Answer<'_, Result<Vec<u8>, CtapError>> {
        Box::pin(self.ctap(request, None, None))
    }
}
