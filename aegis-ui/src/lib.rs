//! AegisCore Embedded Web UI
//! Provides embedded static assets for the dashboard

use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "assets/assets/"]
pub struct Assets;

pub fn get_asset(path: &str) -> Option<rust_embed::EmbeddedFile> {
    Assets::get(path)
}

pub fn list_assets() -> Vec<String> {
    Assets::iter().map(|s| s.to_string()).collect()
}