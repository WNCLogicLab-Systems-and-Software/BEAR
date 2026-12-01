pub mod system;

pub fn render_tools() -> String {
    "Available tools:\n- system".to_string()
}

pub fn list_tools() {
    println!("{}", render_tools());
}
