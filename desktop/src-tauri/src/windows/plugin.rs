#![allow(non_snake_case)]

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use polkey_core::provider::ProviderError;
use tauri::AppHandle;
use tokio::sync::watch;
use windows::core::{implement, interface, IUnknown, IUnknown_Vtbl, GUID, HRESULT};
use windows::Win32::Foundation::{E_FAIL, E_INVALIDARG, E_OUTOFMEMORY, E_POINTER, S_OK};
use windows::Win32::System::Com::CoTaskMemAlloc;

use super::webauthn;
use crate::ceremony::{self, Kind};

const CTAP2_CBOR: i32 = 1;
const OPERATION_TIMEOUT: Duration = Duration::from_secs(150);
const PLUGIN_UNLOCKED: i32 = 1;

const NTE_BAD_SIGNATURE: HRESULT = HRESULT(0x80090006u32 as i32);
const NTE_EXISTS: HRESULT = HRESULT(0x8009000Fu32 as i32);
const NTE_NOT_FOUND: HRESULT = HRESULT(0x80090011u32 as i32);
const NTE_NOT_SUPPORTED: HRESULT = HRESULT(0x80090029u32 as i32);
const NTE_USER_CANCELLED: HRESULT = HRESULT(0x80090036u32 as i32);
const ERROR_BUSY: HRESULT = HRESULT(0x800700AAu32 as i32);

#[repr(C)]
pub struct OperationRequest {
    window: *mut core::ffi::c_void,
    transaction: GUID,
    signature_length: u32,
    signature: *const u8,
    request_type: i32,
    request_length: u32,
    request: *const u8,
}

#[repr(C)]
pub struct OperationResponse {
    length: u32,
    data: *mut u8,
}

#[repr(C)]
pub struct CancelRequest {
    transaction: GUID,
    signature_length: u32,
    signature: *const u8,
}

#[interface("d26bcf6f-b54c-43ff-9f06-d5bf148625f7")]
pub unsafe trait IPluginAuthenticator: IUnknown {
    unsafe fn MakeCredential(&self, request: *const OperationRequest, response: *mut OperationResponse) -> HRESULT;
    unsafe fn GetAssertion(&self, request: *const OperationRequest, response: *mut OperationResponse) -> HRESULT;
    unsafe fn CancelOperation(&self, request: *const CancelRequest) -> HRESULT;
    unsafe fn GetLockStatus(&self, status: *mut i32) -> HRESULT;
}

static RUNNING: Mutex<Option<HashMap<u128, watch::Sender<bool>>>> = Mutex::new(None);

#[implement(IPluginAuthenticator)]
pub struct Authenticator {
    app: AppHandle,
}

impl Authenticator {
    pub fn new(app: AppHandle) -> Self {
        Self { app }
    }

    unsafe fn operate(&self, request: *const OperationRequest, response: *mut OperationResponse, kind: Kind) -> HRESULT {
        if request.is_null() || response.is_null() {
            return E_POINTER;
        }
        (*response).length = 0;
        (*response).data = std::ptr::null_mut();
        let request = &*request;
        if request.request_type != CTAP2_CBOR || request.request.is_null() || request.signature.is_null() {
            return E_INVALIDARG;
        }
        let data = std::slice::from_raw_parts(request.request, request.request_length as usize);
        let signature = std::slice::from_raw_parts(request.signature, request.signature_length as usize);
        let name = match kind {
            Kind::Register => "registration",
            Kind::SignIn => "sign in",
        };
        super::log(&format!("{name}: request of {} bytes, signature of {} bytes", data.len(), signature.len()));
        if let Err(error) = webauthn::verify_request(data, signature) {
            super::log(&format!("{name}: signature rejected: {error}"));
            return NTE_BAD_SIGNATURE;
        }
        let body = match data.first() {
            Some(0x01 | 0x02) => data[1..].to_vec(),
            Some(_) => data.to_vec(),
            None => return E_INVALIDARG,
        };
        let transaction = request.transaction.to_u128();
        let (cancel, cancelled) = watch::channel(false);
        {
            let Ok(mut running) = RUNNING.lock() else { return E_FAIL };
            let running = running.get_or_insert_with(HashMap::new);
            if !running.is_empty() {
                super::log(&format!("{name}: another operation is running"));
                return ERROR_BUSY;
            }
            running.insert(transaction, cancel);
        }
        let app = self.app.clone();
        let original = body.clone();
        let result = tauri::async_runtime::block_on(async move {
            tokio::time::timeout(OPERATION_TIMEOUT, ceremony::run(app, kind, body, cancelled)).await
        });
        if let Ok(mut running) = RUNNING.lock() {
            if let Some(running) = running.as_mut() {
                running.remove(&transaction);
            }
        }
        match &result {
            Ok(Ok(encoded)) => super::log(&format!("{name}: answered with {} bytes", encoded.len())),
            Ok(Err(error)) => super::log(&format!("{name}: failed: {error}")),
            Err(_) => super::log(&format!("{name}: timed out")),
        }
        match result {
            Ok(Ok(encoded)) => {
                let buffer = CoTaskMemAlloc(encoded.len()) as *mut u8;
                if buffer.is_null() {
                    return E_OUTOFMEMORY;
                }
                std::ptr::copy_nonoverlapping(encoded.as_ptr(), buffer, encoded.len());
                (*response).length = encoded.len() as u32;
                (*response).data = buffer;
                if matches!(kind, Kind::Register) {
                    webauthn::remember(&original, &encoded);
                }
                S_OK
            }
            Ok(Err(ProviderError::Cancelled)) => NTE_USER_CANCELLED,
            Ok(Err(ProviderError::NoCredential)) => NTE_NOT_FOUND,
            Ok(Err(ProviderError::Excluded)) => NTE_EXISTS,
            Ok(Err(ProviderError::UnsupportedAlgorithm)) => NTE_NOT_SUPPORTED,
            Ok(Err(_)) => E_FAIL,
            Err(_) => NTE_USER_CANCELLED,
        }
    }
}

impl IPluginAuthenticator_Impl for Authenticator_Impl {
    unsafe fn MakeCredential(&self, request: *const OperationRequest, response: *mut OperationResponse) -> HRESULT {
        self.operate(request, response, Kind::Register)
    }

    unsafe fn GetAssertion(&self, request: *const OperationRequest, response: *mut OperationResponse) -> HRESULT {
        self.operate(request, response, Kind::SignIn)
    }

    unsafe fn CancelOperation(&self, request: *const CancelRequest) -> HRESULT {
        if request.is_null() {
            return E_POINTER;
        }
        let transaction = (*request).transaction.to_u128();
        super::log("cancellation requested by Windows");
        let Ok(running) = RUNNING.lock() else { return E_FAIL };
        match running.as_ref().and_then(|running| running.get(&transaction)) {
            Some(cancel) => {
                let _ = cancel.send(true);
                S_OK
            }
            None => NTE_NOT_FOUND,
        }
    }

    unsafe fn GetLockStatus(&self, status: *mut i32) -> HRESULT {
        if status.is_null() {
            return E_POINTER;
        }
        *status = PLUGIN_UNLOCKED;
        S_OK
    }
}
