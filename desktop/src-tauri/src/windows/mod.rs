mod plugin;
mod webauthn;

use std::ffi::c_void;
use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use windows::core::{implement, IUnknown, Interface, Ref, BOOL, GUID};
use windows::Win32::Foundation::{CLASS_E_NOAGGREGATION, E_POINTER};
use windows::Win32::System::Com::{
    CoInitializeEx, CoInitializeSecurity, CoRegisterClassObject, IClassFactory, IClassFactory_Impl, CLSCTX_LOCAL_SERVER,
    COINIT_APARTMENTTHREADED, COINIT_MULTITHREADED, EOAC_NONE, REGCLS_MULTIPLEUSE, RPC_C_AUTHN_LEVEL_DEFAULT,
    RPC_C_IMP_LEVEL_IMPERSONATE,
};
use tauri::{AppHandle, Manager};

pub use webauthn::{register, registered, unregister};

pub const CLASS_ID: GUID = GUID::from_u128(0x6f3b9a1e_4c2d_4f7a_9d61_8b0e2c5a7f43);

static LOG: OnceLock<PathBuf> = OnceLock::new();

pub fn log(text: &str) {
    let Some(path) = LOG.get() else { return };
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).map(|time| time.as_secs()).unwrap_or(0);
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(file, "{seconds} {} {text}", std::process::id());
    }
}

#[implement(IClassFactory)]
struct Factory {
    app: AppHandle,
}

impl IClassFactory_Impl for Factory_Impl {
    fn CreateInstance(
        &self,
        outer: Ref<'_, IUnknown>,
        interface: *const GUID,
        object: *mut *mut c_void,
    ) -> windows::core::Result<()> {
        if object.is_null() || interface.is_null() {
            return Err(E_POINTER.into());
        }
        unsafe { *object = std::ptr::null_mut() };
        if !outer.is_null() {
            return Err(CLASS_E_NOAGGREGATION.into());
        }
        let authenticator: plugin::IPluginAuthenticator = plugin::Authenticator::new(self.app.clone()).into();
        unsafe { authenticator.query(interface, object).ok() }
    }

    fn LockServer(&self, _lock: BOOL) -> windows::core::Result<()> {
        Ok(())
    }
}

pub fn prepare_process() {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let _ = CoInitializeSecurity(
            None,
            -1,
            None,
            None,
            RPC_C_AUTHN_LEVEL_DEFAULT,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
            None,
        );
    }
}

pub fn serve(app: AppHandle) {
    if let Ok(directory) = app.path().app_data_dir() {
        let _ = std::fs::create_dir_all(&directory);
        let _ = LOG.set(directory.join("plugin.log"));
    }
    std::thread::spawn(move || unsafe {
        if let Err(error) = CoInitializeEx(None, COINIT_MULTITHREADED).ok() {
            log(&format!("COM initialisation failed: {error}"));
            return;
        }
        let factory: IClassFactory = Factory { app }.into();
        if let Err(error) = CoRegisterClassObject(&CLASS_ID, &factory, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE) {
            log(&format!("class registration failed: {error}"));
            return;
        }
        log("class registered, waiting for Windows");
        loop {
            std::thread::park();
        }
    });
}
