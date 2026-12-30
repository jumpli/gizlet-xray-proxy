mod app;
mod ctrl;

fn main() {
    if std::env::var_os("GIZLET_WINDOW").is_none() {
        std::env::set_var("GIZLET_WINDOW", "640x480");
    }
    app::run();
}
