use std::path::PathBuf;

#[derive(Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct Settings {
    pub pinned_device: Option<String>,
    #[serde(default)]
    pub link: Option<String>,
}

pub struct IdentityStore {
    path: PathBuf,
}

impl IdentityStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn settings(&self) -> std::io::Result<Settings> {
        match std::fs::read(&self.path) {
            Ok(data) => serde_json::from_slice(&data).map_err(std::io::Error::from),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(error) => Err(error),
        }
    }

    pub fn load(&self) -> std::io::Result<Option<String>> {
        Ok(self.settings()?.pinned_device)
    }

    pub fn save(&self, identity: Option<&str>) -> std::io::Result<()> {
        let mut settings = self.settings().unwrap_or_default();
        settings.pinned_device = identity.map(str::to_string);
        self.write(&settings)
    }

    pub fn save_link(&self, link: &str) -> std::io::Result<()> {
        let mut settings = self.settings()?;
        settings.link = Some(link.to_string());
        self.write(&settings)
    }

    fn write(&self, settings: &Settings) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let temporary = self.path.with_extension("tmp");
        std::fs::write(&temporary, serde_json::to_vec_pretty(settings)?)?;
        std::fs::rename(&temporary, &self.path)
    }
}
