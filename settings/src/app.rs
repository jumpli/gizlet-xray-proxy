use crate::ctrl;
use rayui::prelude::*;
use rayui::shell::Page;
use serde_json::{json, Value};
use std::sync::mpsc::{self, Receiver, TryRecvError};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Home,
    Nodes,
}

#[derive(Clone)]
enum Msg {
    OpenSubscription,
    Edit(KeyboardMsg),
    Refresh,
    OpenNodes,
    SelectNode(usize),
    ToggleGlobal,
    Back,
    Done(Result<Value, String>),
}

struct Settings {
    status: Option<Value>,
    nodes: Vec<String>,
    selected: usize,
    route: Route,
    keyboard: Option<Keyboard>,
    work: Option<Receiver<Result<Value, String>>>,
    toast: Option<(String, f64)>,
    last_poll: f64,
}

fn tr(en: &'static str, zh: &'static str) -> &'static str {
    if Strings::current() == Strings::ZH {
        zh
    } else {
        en
    }
}

fn str_field(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

fn bool_field(v: &Value, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn usize_field(v: &Value, key: &str) -> usize {
    v.get(key).and_then(Value::as_u64).unwrap_or(0) as usize
}

impl Settings {
    fn new() -> Self {
        Self {
            status: None,
            nodes: Vec::new(),
            selected: 0,
            route: Route::Home,
            keyboard: None,
            work: None,
            toast: None,
            last_poll: -100.0,
        }
    }

    fn send(&mut self, req: Value) {
        if self.work.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.work = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(ctrl::call(req));
        });
    }

    fn seed_text() -> Vec<String> {
        [
            "XRay Global Proxy",
            "Subscription URL",
            "Refresh subscription",
            "Select node",
            "Global transparent proxy",
            "Back",
            "Fn  Exit",
            "Running",
            "Stopped",
            "On",
            "Off",
            "Current node",
            "Nodes",
            "Mode",
            "Subscribe first",
            "XRay 全局代理",
            "订阅链接",
            "刷新订阅",
            "选择节点",
            "全局透明代理",
            "返回",
            "运行中",
            "已停止",
            "已开启",
            "已关闭",
            "当前节点",
            "节点数",
            "模式",
            "请先导入订阅链接",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    }

    fn home_view(&self) -> Page<Msg> {
        let st = self.status.clone().unwrap_or_else(|| json!({}));
        let running = bool_field(&st, "running");
        let global = bool_field(&st, "global");
        let mode = str_field(&st, "mode");
        let node = str_field(&st, "node");
        let count = usize_field(&st, "node_count");
        let error = str_field(&st, "last_error");
        let busy = self.work.is_some();

        let mut rows = vec![
            list_row(tr("Status", "运行状态"))
                .value(if running { tr("Running", "运行中") } else { tr("Stopped", "已停止") }),
            list_row(tr("Global transparent proxy", "全局透明代理"))
                .value(if global { tr("On", "已开启") } else { tr("Off", "已关闭") }),
            list_row(tr("Mode", "模式")).value(if mode.is_empty() { "-" } else { &mode }),
            list_row(tr("Current node", "当前节点"))
                .value(if node.is_empty() { "-" } else { &node }),
            list_row(tr("Nodes", "节点数")).value(format!("{}", count)),
        ];
        if !error.is_empty() {
            rows.push(list_row(tr("Error", "错误")).value(error));
        }
        rows.push(
            list_row(tr("Subscription URL", "订阅链接"))
                .chevron()
                .on_press(Msg::OpenSubscription),
        );
        let refresh = list_row(tr("Refresh subscription", "刷新订阅")).on_press(Msg::Refresh);
        rows.push(if busy { refresh.trailing(Trailing::Spinner) } else { refresh });
        rows.push(
            list_row(tr("Select node", "选择节点"))
                .chevron()
                .on_press(Msg::OpenNodes),
        );
        rows.push(
            list_row(tr("Global transparent proxy", "全局透明代理"))
                .with_switch(global)
                .on_press(Msg::ToggleGlobal),
        );

        let body = column([
            column(rows).gap(5.0).pad(6.0).fill().scroll(),
            text(tr("Fn  Exit", "Fn  退出"))
                .style(Type::Caption)
                .role(Role::OnSurfaceVariant),
        ])
        .gap(6.0)
        .fill();
        page(tr("XRay Global Proxy", "XRay 全局代理")).body(body)
    }

    fn nodes_view(&self) -> Page<Msg> {
        let mut rows = Vec::new();
        if self.nodes.is_empty() {
            rows.push(list_row(tr("Subscribe first", "请先导入订阅链接")));
        }
        for (i, name) in self.nodes.iter().enumerate() {
            rows.push(
                list_row(format!("{}. {}", i + 1, name))
                    .checked(i == self.selected)
                    .on_press(Msg::SelectNode(i)),
            );
        }
        let body = column([
            column(rows).gap(5.0).pad(6.0).fill().scroll(),
            text(tr("B  Back", "B  返回"))
                .style(Type::Caption)
                .role(Role::OnSurfaceVariant),
        ])
        .gap(6.0)
        .fill();
        page(tr("Select node", "选择节点"))
            .body(body)
            .on_back(Msg::Back)
    }
}

impl App for Settings {
    type Msg = Msg;

    fn title(&self) -> String {
        tr("XRay Global Proxy", "XRay 全局代理").into()
    }

    fn sounds(&self) -> bool {
        false
    }

    fn seed_text(&self) -> Vec<String> {
        Self::seed_text()
    }

    fn view(&self) -> Element<Msg> {
        let mut p = match self.route {
            Route::Home => self.home_view(),
            Route::Nodes => self.nodes_view(),
        };
        if let Some((msg, since)) = &self.toast {
            p = p.overlay(Some(toast(msg.clone(), since.to_bits())));
        }
        if let Some(kb) = &self.keyboard {
            p = p.overlay(Some(kb.view(Msg::Edit)));
        }
        p.into()
    }

    fn update(&mut self, msg: Msg, cx: &mut Cx) {
        match msg {
            Msg::OpenSubscription => {
                let url = str_field(self.status.as_ref().unwrap_or(&json!({})), "subscription_url");
                let title = tr("Subscription URL", "订阅链接");
                self.keyboard = Some(Keyboard::new(title, url).max_len(2048));
            }
            Msg::Edit(key) => {
                if let Some(kb) = &mut self.keyboard {
                    if let Some(event) = kb.update(key) {
                        self.keyboard = None;
                        if let KeyboardEvent::Submit(value) = event {
                            self.send(json!({"cmd": "set_subscription", "url": value}));
                        }
                    }
                }
            }
            Msg::Refresh => {
                self.send(json!({"cmd": "refresh"}));
            }
            Msg::OpenNodes => {
                self.route = Route::Nodes;
                self.send(json!({"cmd": "nodes"}));
            }
            Msg::SelectNode(index) => {
                self.route = Route::Home;
                self.send(json!({"cmd": "select_node", "index": index}));
            }
            Msg::ToggleGlobal => {
                let enabled = !bool_field(self.status.as_ref().unwrap_or(&json!({})), "global");
                self.send(json!({"cmd": "set_global", "enabled": enabled}));
            }
            Msg::Back => {
                self.route = Route::Home;
            }
            Msg::Done(result) => {
                self.last_poll = cx.now;
                match result {
                    Ok(v) => {
                        if let Some(nodes) = v.get("nodes").and_then(Value::as_array) {
                            self.nodes = nodes.iter().map(|n| n.to_string()).collect();
                            self.selected = v.get("selected").and_then(Value::as_u64).unwrap_or(0) as usize;
                        }
                        if let Some(st) = v.get("status") {
                            self.status = Some(st.clone());
                        } else if v.get("cmd").is_none() && v.get("engine").is_some() {
                            self.status = Some(v.clone());
                        }
                        if let Some(err) = v.get("error").and_then(Value::as_str) {
                            if !err.is_empty() {
                                self.toast = Some((format!("{}: {}", tr("Failed", "失败"), err), cx.now));
                            }
                        }
                        if self.route == Route::Nodes && v.get("nodes").is_some() {
                            self.send(json!({"cmd": "status"}));
                        }
                    }
                    Err(e) => {
                        self.toast = Some((format!("{}: {}", tr("Failed", "失败"), e), cx.now));
                    }
                }
            }
        }
    }

    fn tick(&mut self, cx: &mut Cx) -> bool {
        let mut changed = false;
        if let Some(rx) = &self.work {
            match rx.try_recv() {
                Ok(res) => {
                    self.work = None;
                    self.update(Msg::Done(res), cx);
                    changed = true;
                }
                Err(TryRecvError::Disconnected) => {
                    self.work = None;
                    self.toast = Some((tr("Service stopped", "后台服务已停止").into(), cx.now));
                    changed = true;
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if self.work.is_none() && self.keyboard.is_none() && cx.now - self.last_poll >= 3.0 {
            self.send(json!({"cmd": "status"}));
            self.last_poll = cx.now;
        }
        if self.toast.as_ref().is_some_and(|(_, since)| cx.now - since >= 4.0) {
            self.toast = None;
            changed = true;
        }
        changed
    }
}

pub fn run() {
    rayui::run(Settings::new());
}
