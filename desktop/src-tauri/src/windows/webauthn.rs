use ciborium::value::Value;
use polkey_core::provider::{decode_map, encode, field, integer, named, text};
use sha2::{Digest, Sha256};
use windows::core::{w, GUID, HRESULT, PCSTR, PCWSTR};
use windows::Win32::Security::Cryptography::{
    NCryptFreeObject, NCryptImportKey, NCryptOpenStorageProvider, NCryptVerifySignature, BCRYPT_PAD_PSS,
    BCRYPT_PSS_PADDING_INFO, BCRYPT_PUBLIC_KEY_BLOB, BCRYPT_RSAPUBLIC_MAGIC, BCRYPT_SHA256_ALGORITHM, NCRYPT_FLAGS,
    NCRYPT_HANDLE, NCRYPT_KEY_HANDLE, NCRYPT_PROV_HANDLE,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};

use super::CLASS_ID;

const NAME: PCWSTR = w!("Polkey");
const PLUGIN_RP_ID: PCWSTR = w!("polkey.local");

#[repr(C)]
struct AddOptions {
    name: PCWSTR,
    class_id: *const GUID,
    rp_id: PCWSTR,
    light_logo: PCWSTR,
    dark_logo: PCWSTR,
    info_length: u32,
    info: *const u8,
    rp_id_count: u32,
    rp_ids: *const PCWSTR,
}

#[repr(C)]
struct AddResponse {
    key_length: u32,
    key: *const u8,
}

#[repr(C)]
struct CredentialDetails {
    credential_id_length: u32,
    credential_id: *const u8,
    rp_id: PCWSTR,
    rp_name: PCWSTR,
    user_id_length: u32,
    user_id: *const u8,
    user_name: PCWSTR,
    display_name: PCWSTR,
}

type Add = unsafe extern "system" fn(*const AddOptions, *mut *mut AddResponse) -> HRESULT;
type FreeAdd = unsafe extern "system" fn(*mut AddResponse);
type ByClass = unsafe extern "system" fn(*const GUID) -> HRESULT;
type State = unsafe extern "system" fn(*const GUID, *mut i32) -> HRESULT;
type SigningKey = unsafe extern "system" fn(*const GUID, *mut u32, *mut *mut u8) -> HRESULT;
type FreeKey = unsafe extern "system" fn(*mut u8);
type AddCredentials = unsafe extern "system" fn(*const GUID, u32, *const CredentialDetails) -> HRESULT;

unsafe fn function<T: Copy>(name: &[u8]) -> Result<T, String> {
    let library = LoadLibraryExW(w!("webauthn.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32).map_err(|error| error.to_string())?;
    let address = GetProcAddress(library, PCSTR(name.as_ptr()))
        .ok_or_else(|| "This version of Windows does not support passkey providers.".to_string())?;
    Ok(std::mem::transmute_copy::<_, T>(&address))
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn registered() -> bool {
    unsafe {
        let Ok(state) = function::<State>(b"WebAuthNPluginGetAuthenticatorState\0") else { return false };
        let mut value = 0;
        state(&CLASS_ID, &mut value).is_ok()
    }
}

fn information(aaguid: &[u8]) -> Vec<u8> {
    let algorithm = |value: i64| {
        Value::Map(vec![(text("alg"), Value::Integer(value.into())), (text("type"), text("public-key"))])
    };
    encode(&Value::Map(vec![
        (integer(1), Value::Array(vec![text("FIDO_2_0"), text("FIDO_2_1")])),
        (integer(3), Value::Bytes(aaguid.to_vec())),
        (
            integer(4),
            Value::Map(vec![
                (text("rk"), Value::Bool(true)),
                (text("up"), Value::Bool(true)),
                (text("uv"), Value::Bool(true)),
            ]),
        ),
        (integer(9), Value::Array(vec![text("internal")])),
        (integer(10), Value::Array([-7, -8, -257, -48, -49, -50].into_iter().map(algorithm).collect())),
    ]))
}

pub fn register(aaguid: &[u8]) -> Result<(), String> {
    let info = information(aaguid);
    let options = AddOptions {
        name: NAME,
        class_id: &CLASS_ID,
        rp_id: PLUGIN_RP_ID,
        light_logo: PCWSTR::null(),
        dark_logo: PCWSTR::null(),
        info_length: info.len() as u32,
        info: info.as_ptr(),
        rp_id_count: 0,
        rp_ids: std::ptr::null(),
    };
    unsafe {
        let add = function::<Add>(b"WebAuthNPluginAddAuthenticator\0")?;
        let free = function::<FreeAdd>(b"WebAuthNPluginFreeAddAuthenticatorResponse\0")?;
        let mut response = std::ptr::null_mut();
        let result = add(&options, &mut response);
        if !response.is_null() {
            free(response);
        }
        super::log(&format!("provider registration result 0x{:08x}", result.0 as u32));
        result.ok().map_err(|error| {
            format!("Windows refused the registration ({error}). The application must be installed as a package.")
        })
    }
}

pub fn unregister() -> Result<(), String> {
    unsafe {
        let remove = function::<ByClass>(b"WebAuthNPluginRemoveAuthenticator\0")?;
        remove(&CLASS_ID).ok().map_err(|error| error.to_string())
    }
}

pub fn verify_request(data: &[u8], signature: &[u8]) -> Result<(), String> {
    unsafe {
        let get = function::<SigningKey>(b"WebAuthNPluginGetOperationSigningPublicKey\0")?;
        let free = function::<FreeKey>(b"WebAuthNPluginFreePublicKeyResponse\0")?;
        let mut length = 0u32;
        let mut pointer = std::ptr::null_mut();
        get(&CLASS_ID, &mut length, &mut pointer).ok().map_err(|error| error.to_string())?;
        if pointer.is_null() || length < 4 {
            return Err("Windows returned no signing key".into());
        }
        let key = std::slice::from_raw_parts(pointer, length as usize).to_vec();
        free(pointer);
        verify_with(&key, data, signature)
    }
}

unsafe fn verify_with(blob: &[u8], data: &[u8], signature: &[u8]) -> Result<(), String> {
    let mut provider = NCRYPT_PROV_HANDLE::default();
    NCryptOpenStorageProvider(&mut provider, None, 0).map_err(|error| error.to_string())?;
    let mut key = NCRYPT_KEY_HANDLE::default();
    let imported = NCryptImportKey(provider, None, BCRYPT_PUBLIC_KEY_BLOB, None, &mut key, blob, NCRYPT_FLAGS(0));
    let result = imported.and_then(|()| {
        let hash = Sha256::digest(data);
        let magic = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]);
        let padding = BCRYPT_PSS_PADDING_INFO { pszAlgId: BCRYPT_SHA256_ALGORITHM, cbSalt: 32 };
        let verified = if magic == BCRYPT_RSAPUBLIC_MAGIC.0 {
            NCryptVerifySignature(key, Some(&padding as *const _ as *const _), &hash, signature, NCRYPT_FLAGS(BCRYPT_PAD_PSS.0))
        } else {
            NCryptVerifySignature(key, None, &hash, signature, NCRYPT_FLAGS(0))
        };
        let _ = NCryptFreeObject(NCRYPT_HANDLE(key.0));
        verified
    });
    let _ = NCryptFreeObject(NCRYPT_HANDLE(provider.0));
    result.map_err(|error| error.to_string())
}

pub fn remember(request: &[u8], response: &[u8]) {
    let (Some(request), Some(response)) = (decode_map(request), decode_map(response)) else { return };
    let Some(data) = field(&response, 2).and_then(Value::as_bytes) else { return };
    if data.len() < 55 {
        return;
    }
    let length = u16::from_be_bytes([data[53], data[54]]) as usize;
    let Some(credential) = data.get(55..55 + length) else { return };
    let (Some(rp), Some(user)) = (field(&request, 2), field(&request, 3)) else { return };
    let string = |entry: &Value, name: &str| named(entry, name).and_then(Value::as_text).unwrap_or_default().to_string();
    let rp_id = wide(&string(rp, "id"));
    let rp_name = wide(&Some(string(rp, "name")).filter(|name| !name.is_empty()).unwrap_or_else(|| string(rp, "id")));
    let user_name = wide(&string(user, "name"));
    let display_name = wide(&string(user, "displayName"));
    let Some(user_id) = named(user, "id").and_then(Value::as_bytes) else { return };
    let details = CredentialDetails {
        credential_id_length: credential.len() as u32,
        credential_id: credential.as_ptr(),
        rp_id: PCWSTR(rp_id.as_ptr()),
        rp_name: PCWSTR(rp_name.as_ptr()),
        user_id_length: user_id.len() as u32,
        user_id: user_id.as_ptr(),
        user_name: PCWSTR(user_name.as_ptr()),
        display_name: PCWSTR(display_name.as_ptr()),
    };
    unsafe {
        if let Ok(add) = function::<AddCredentials>(b"WebAuthNPluginAuthenticatorAddCredentials\0") {
            let result = add(&CLASS_ID, 1, &details);
            super::log(&format!("credential list update result 0x{:08x}", result.0 as u32));
        }
    }
}
