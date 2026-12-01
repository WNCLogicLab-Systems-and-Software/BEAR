pub const PACKAGE_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SOURCE_REVISION: &str = match option_env!("WORKBENCH_SOURCE_REVISION") {
    Some(revision) => revision,
    None => "unverified",
};

pub fn build_identity_text() -> String {
    format!("bear {PACKAGE_VERSION}\nsource_revision={SOURCE_REVISION}")
}
