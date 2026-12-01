pub fn render_status() -> String {
    "System tool online.".to_string()
}

pub fn status() {
    println!("{}", render_status());
}
